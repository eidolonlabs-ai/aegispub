package httpclient

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

var (
	// Blocked non-public CIDRs (RFC1918, loopback, link-local, CGNAT, ULA, Fly 6PN, multicast).
	blockedPrefixes = mustParsePrefixes([]string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"224.0.0.0/4",
		"240.0.0.0/4",
		"::/128",
		"::1/128",
		"::/96",           // Deprecated IPv4-compatible IPv6 (RFC 4291)
		"64:ff9b::/96",    // NAT64 well-known prefix (RFC 6052)
		"64:ff9b:1::/48",  // NAT64 local-use prefix (RFC 8215)
		"::ffff:0:0:0/96", // IPv4-translated addresses (RFC 2765)
		"100::/64",        // Discard-only (RFC 6666)
		"2001::/23",       // Teredo (2001::/32) & IETF protocol assignments (RFC 6890)
		"2001:2::/48",     // Benchmarking (RFC 5180)
		"2001:20::/28",    // ORCHIDv2 (RFC 7343)
		"2001:db8::/32",   // Documentation (RFC 3849)
		"2002::/16",       // 6to4 (RFC 3056)
		"fc00::/7",
		"fdaa::/16", // Fly.io 6PN internal mesh
		"fe80::/10",
		"ff00::/8",
	})
)

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			panic(err)
		}
		out = append(out, p)
	}
	return out
}

// Options configures an SSRF-hardened HTTP client.
type Options struct {
	Timeout            time.Duration
	AllowPrivate       bool           // test-only bypass for local two-instance federation
	AllowedPrivateCIDR []netip.Prefix // explicit allowlist (e.g. Fly 6PN for internal webhooks)
	RequireHTTPS       bool
	MaxRedirects       int
	NoRedirects        bool // disable redirect following (recommended for signed POSTs/webhooks)
}

type schemeGuardTransport struct {
	requireHTTPS bool
	next         http.RoundTripper
}

func (t *schemeGuardTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || (req.URL.Scheme != "http" && req.URL.Scheme != "https") {
		return nil, fmt.Errorf("ssrf: unsupported URL scheme %q", req.URL.Scheme)
	}
	if t.requireHTTPS && req.URL.Scheme != "https" {
		return nil, fmt.Errorf("ssrf: non-https scheme %q blocked", req.URL.Scheme)
	}
	if strings.Contains(req.URL.Host, "%") {
		return nil, errors.New("ssrf: zoned IPv6 host blocked")
	}
	return t.next.RoundTrip(req)
}

// NewSafeClient builds an *http.Client that validates every resolved IP at connect time
// (immune to DNS rebinding) and on every redirect hop.
func NewSafeClient(opts Options) *http.Client {
	if opts.Timeout <= 0 {
		opts.Timeout = 15 * time.Second
	}
	if opts.MaxRedirects <= 0 {
		opts.MaxRedirects = 5
	}

	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			if opts.AllowPrivate {
				return nil
			}
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("ssrf: invalid dial address %q: %w", address, err)
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("ssrf: unparseable IP %q: %w", host, err)
			}
			if err := ValidateIP(addr, opts.AllowedPrivateCIDR); err != nil {
				return err
			}
			return nil
		},
	}

	baseTransport := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	return &http.Client{
		Timeout: opts.Timeout,
		Transport: &schemeGuardTransport{
			requireHTTPS: opts.RequireHTTPS,
			next:         otelhttp.NewTransport(baseTransport),
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if opts.NoRedirects {
				return http.ErrUseLastResponse
			}
			if len(via) >= opts.MaxRedirects {
				return errors.New("ssrf: too many redirects")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("ssrf: redirect to unsupported scheme %q blocked", req.URL.Scheme)
			}
			if opts.RequireHTTPS && req.URL.Scheme != "https" {
				return fmt.Errorf("ssrf: redirect to non-https scheme %q blocked", req.URL.Scheme)
			}
			if strings.Contains(req.URL.Host, "%") {
				return errors.New("ssrf: zoned IPv6 host blocked")
			}
			// Strip HTTP Signature and Authorization headers on any redirect so signed
			// outbound requests never send stale (request-target)/Host signatures or leak credentials.
			req.Header.Del("Signature")
			req.Header.Del("Signature-Input")
			req.Header.Del("Authorization")
			return nil
		},
	}
}

// ValidateIP returns an error if addr is in a blocked private/internal range and not explicitly allowed.
func ValidateIP(addr netip.Addr, allowed []netip.Prefix) error {
	addr = addr.Unmap().WithZone("")
	for _, allow := range allowed {
		if allow.Contains(addr) {
			return nil
		}
	}
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return fmt.Errorf("ssrf: blocked non-public IP %s", addr.String())
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return fmt.Errorf("ssrf: blocked IP %s in restricted range %s", addr.String(), p.String())
		}
	}
	return nil
}

// ReadBounded reads at most maxBytes from r and returns an error if the body exceeds the limit.
func ReadBounded(r io.Reader, maxBytes int64) ([]byte, error) {
	limited := io.LimitReader(r, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response body exceeded %d bytes", maxBytes)
	}
	return data, nil
}
