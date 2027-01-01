package httpclient

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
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
