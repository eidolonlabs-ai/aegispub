package httpclient

import (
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
