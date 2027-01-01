package httpclient

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestValidateIPBlocksPrivateAndFly6PN(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.5",
		"172.16.1.1",
		"192.168.1.1",
		"169.254.169.254",
		"::1",
		"fdaa:0:1234::1",
		"::ffff:127.0.0.1",
		"64:ff9b::127.0.0.1",     // NAT64 well-known prefix (RFC 6052)
		"64:ff9b:1::10.0.0.1",    // NAT64 local-use prefix (RFC 8215)
		"::ffff:0:127.0.0.1",     // IPv4-translated (RFC 2765)
		"2002:7f00:0001::1",      // 6to4 (RFC 3056)
		"100::1",                 // Discard-only (RFC 6666)
		"2001:2::1",              // Benchmarking (RFC 5180)
		"2001:db8::1",            // Documentation (RFC 3849)
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if err := ValidateIP(addr, nil); err == nil {
			t.Errorf("expected %s to be blocked", raw)
		}
	}

	// Public IP allowed
	if err := ValidateIP(netip.MustParseAddr("1.1.1.1"), nil); err != nil {
		t.Errorf("expected 1.1.1.1 allowed: %v", err)
	}

	// Explicit Fly 6PN CIDR allowlist permits fdaa::/16 for internal webhooks
	fly6PN := []netip.Prefix{netip.MustParsePrefix("fdaa::/16")}
	if err := ValidateIP(netip.MustParseAddr("fdaa:0:1234::1"), fly6PN); err != nil {
		t.Errorf("expected fdaa::1 allowed with explicit allowlist: %v", err)
	}
	if err := ValidateIP(netip.MustParseAddr("127.0.0.1"), fly6PN); err == nil {
		t.Errorf("expected 127.0.0.1 still blocked when only fdaa::/16 is allowlisted")
	}
}

func TestNewSafeClientStripsSignatureAndAuthOnRedirect(t *testing.T) {
	var gotSig, gotSigInput, gotAuth string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("Signature")
		gotSigInput = r.Header.Get("Signature-Input")
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/final", http.StatusFound)
	}))
	defer redirector.Close()

	client := NewSafeClient(Options{AllowPrivate: true})
	req, err := http.NewRequest(http.MethodGet, redirector.URL+"/start", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Signature", `keyId="https://local.test/users/a#main-key",signature="abc"`)
	req.Header.Set("Signature-Input", `sig1=("@method")`)
	req.Header.Set("Authorization", "Bearer secret-token")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("redirect request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if gotSig != "" || gotSigInput != "" || gotAuth != "" {
		t.Fatalf("expected Signature/Signature-Input/Authorization stripped on redirect, got sig=%q sigInput=%q auth=%q", gotSig, gotSigInput, gotAuth)
	}
}

func TestRound3_H1_ZonedIPv6AndTranslationPrefixes(t *testing.T) {
	blocked := []string{
		// Zoned IPv6 bypass attempts (%eth0 / %lo0)
		"64:ff9b::169.254.169.254%eth0",
		"64:ff9b:1::10.0.0.1%eth0",
		"fc00::1%lo0",
		"fdaa:0:1234::1%eth0",
		"fe80::1%lo0",
		"::1%lo0",
		"::ffff:127.0.0.1%eth0",
		"2001:db8::1%eth0",
		// Deprecated IPv4-compatible IPv6 (::/96)
		"::127.0.0.1",
		"::169.254.169.254",
		"::10.0.0.1%eth0",
		// Teredo & IETF protocol assignments (2001::/23)
		"2001::1",
		"2001:0:4136:e378:8000:63bf:3fff:fdd2",
		"2001:0:4136:e378:8000:63bf:3fff:fdd2%eth0",
		"2001:1::1",
		// ORCHIDv2 (2001:20::/28)
		"2001:20::1",
		"2001:2f:ffff::1%lo0",
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if err := ValidateIP(addr, nil); err == nil {
			t.Errorf("expected %s to be blocked by ValidateIP", raw)
		}
	}

	// Zoned Fly 6PN address IS allowed when fdaa::/16 is explicitly allowlisted.
	fly6PN := []netip.Prefix{netip.MustParsePrefix("fdaa::/16")}
	if err := ValidateIP(netip.MustParseAddr("fdaa:0:1234::1%eth0"), fly6PN); err != nil {
		t.Errorf("expected zoned fdaa::/16 allowed when explicitly allowlisted: %v", err)
	}
	// Zoned NAT64 metadata remains blocked even when fdaa::/16 is allowlisted.
	if err := ValidateIP(netip.MustParseAddr("64:ff9b::169.254.169.254%eth0"), fly6PN); err == nil {
		t.Errorf("expected zoned NAT64 metadata IP blocked when only fdaa::/16 is allowlisted")
	}

	// Normal global unicast IPv6 addresses outside 2001::/23 and 2001:20::/28 remain allowed.
	for _, pub := range []string{"2606:4700:4700::1111", "2001:4860:4860::8888"} {
		if err := ValidateIP(netip.MustParseAddr(pub), nil); err != nil {
			t.Errorf("expected public IPv6 %s allowed, got: %v", pub, err)
		}
	}
}

func TestRound4_M2_NewSafeClientBlocksZonedIPv6URLAndRedirect(t *testing.T) {
	// 1. Direct request to a zoned IPv6 literal must be rejected before dialing.
	client := NewSafeClient(Options{})
	req, err := http.NewRequest(http.MethodGet, "https://[2001:4860:4860::8888%25eth0]/users/alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "zoned IPv6 host blocked") {
		t.Fatalf("expected zoned IPv6 direct request to fail with 'zoned IPv6 host blocked', got resp=%v err=%v", resp, err)
	}

	// 2. Redirect to a zoned IPv6 literal must also be rejected in CheckRedirect.
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://[2001:4860:4860::8888%25eth0]/final", http.StatusFound)
	}))
	defer redirector.Close()

	allowPrivClient := NewSafeClient(Options{AllowPrivate: true})
	resp2, err := allowPrivClient.Get(redirector.URL + "/start")
	if resp2 != nil {
		resp2.Body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "zoned IPv6 host blocked") {
		t.Fatalf("expected redirect to zoned IPv6 to fail with 'zoned IPv6 host blocked', got resp=%v err=%v", resp2, err)
	}
}
