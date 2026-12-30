package config_test

import (
	"testing"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
)

func TestLoadFromEnvRejectsPlaceholderSecrets(t *testing.T) {
	badMasters := []string{
		"REPLACE_WITH_64_HEX_CHARS_FROM_OPENSSL_RAND_HEX_32",
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"change-me-master-key",
	}
	for _, mk := range badMasters {
		t.Setenv("AEGIS_DATABASE_URL", "sqlite:///tmp/test.db")
		t.Setenv("AEGIS_MASTER_KEY", mk)
		t.Setenv("AEGIS_ADMIN_API_KEY", "a9f3e2d1c4b5a69788796a5b4c3d2e1f0a1b2c3d4e5f6071")
		if _, err := config.LoadFromEnv(); err == nil {
			t.Fatalf("expected LoadFromEnv to reject placeholder AEGIS_MASTER_KEY %q", mk)
		}
	}

	badAdmins := []string{
		"REPLACE_WITH_48_HEX_CHARS_FROM_OPENSSL_RAND_HEX_24",
		"change-me-admin-api-key-24chars",
	}
	for _, ak := range badAdmins {
		t.Setenv("AEGIS_DATABASE_URL", ":memory:")
		t.Setenv("AEGIS_MASTER_KEY", "")
		t.Setenv("AEGIS_ADMIN_API_KEY", ak)
		if _, err := config.LoadFromEnv(); err == nil {
			t.Fatalf("expected LoadFromEnv to reject placeholder AEGIS_ADMIN_API_KEY %q", ak)
		}
	}

	// Valid random hex secrets succeed.
	t.Setenv("AEGIS_DATABASE_URL", "sqlite:///tmp/test.db")
	t.Setenv("AEGIS_MASTER_KEY", "a9f3e2d1c4b5a69788796a5b4c3d2e1f0a1b2c3d4e5f60718293a4b5c6d7e8f9")
	t.Setenv("AEGIS_ADMIN_API_KEY", "f1e2d3c4b5a69788796a5b4c3d2e1f0a1b2c3d4e5f607182")
	if _, err := config.LoadFromEnv(); err != nil {
		t.Fatalf("expected valid config to load, got: %v", err)
	}
}
