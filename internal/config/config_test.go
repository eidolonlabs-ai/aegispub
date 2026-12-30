package config_test

import (
	"testing"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
)

func TestLoadFromEnvValidatesDatabaseAndSecrets(t *testing.T) {
	const validPG = "postgres://aegispub:secret@localhost:5432/aegispub?sslmode=disable"
	const validMaster = "a9f3e2d1c4b5a69788796a5b4c3d2e1f0a1b2c3d4e5f60718293a4b5c6d7e8f9"
	const validAdmin = "f1e2d3c4b5a69788796a5b4c3d2e1f0a1b2c3d4e5f607182"

	// Missing, SQLite, plain-file, or malformed database URLs are rejected.
	for _, badDB := range []string{"", "sqlite:///tmp/test.db", ":memory:", "aegispub.db", "postgres://[::1:bad"} {
		t.Setenv("AEGIS_DATABASE_URL", badDB)
		t.Setenv("AEGIS_MASTER_KEY", validMaster)
		t.Setenv("AEGIS_ADMIN_API_KEY", validAdmin)
		if _, err := config.LoadFromEnv(); err == nil {
			t.Fatalf("expected LoadFromEnv to reject AEGIS_DATABASE_URL %q", badDB)
		}
	}

	// Missing or placeholder master keys are rejected.
	badMasters := []string{
		"",
		"REPLACE_WITH_64_HEX_CHARS_FROM_OPENSSL_RAND_HEX_32",
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"change-me-master-key",
	}
	for _, mk := range badMasters {
		t.Setenv("AEGIS_DATABASE_URL", validPG)
		t.Setenv("AEGIS_MASTER_KEY", mk)
		t.Setenv("AEGIS_ADMIN_API_KEY", validAdmin)
		if _, err := config.LoadFromEnv(); err == nil {
			t.Fatalf("expected LoadFromEnv to reject AEGIS_MASTER_KEY %q", mk)
		}
	}

	badAdmins := []string{
		"REPLACE_WITH_48_HEX_CHARS_FROM_OPENSSL_RAND_HEX_24",
		"change-me-admin-api-key-24chars",
	}
	for _, ak := range badAdmins {
		t.Setenv("AEGIS_DATABASE_URL", validPG)
		t.Setenv("AEGIS_MASTER_KEY", validMaster)
		t.Setenv("AEGIS_ADMIN_API_KEY", ak)
		if _, err := config.LoadFromEnv(); err == nil {
			t.Fatalf("expected LoadFromEnv to reject placeholder AEGIS_ADMIN_API_KEY %q", ak)
		}
	}

	// Valid Postgres URI and libpq keyword/value DSNs (e.g. Unix socket) succeed,
	// and privacy-first defaults disable public directory & Atom/RSS feeds unless opted in.
	for _, okDB := range []string{validPG, "host=/var/run/postgresql dbname=aegispub user=aegispub"} {
		t.Setenv("AEGIS_DATABASE_URL", okDB)
		t.Setenv("AEGIS_MASTER_KEY", validMaster)
		t.Setenv("AEGIS_ADMIN_API_KEY", validAdmin)
		t.Setenv("AEGIS_PUBLIC_DIRECTORY_ENABLED", "")
		t.Setenv("AEGIS_ATOM_FEEDS_ENABLED", "")
		cfg, err := config.LoadFromEnv()
		if err != nil {
			t.Fatalf("expected valid config (%s) to load, got: %v", okDB, err)
		}
		if !cfg.DisallowPublicDirectory || !cfg.DisallowAtomFeeds {
			t.Fatalf("expected DisallowPublicDirectory and DisallowAtomFeeds to default true, got dir=%v atom=%v",
				cfg.DisallowPublicDirectory, cfg.DisallowAtomFeeds)
		}
	}

	t.Setenv("AEGIS_DATABASE_URL", validPG)
	t.Setenv("AEGIS_MASTER_KEY", validMaster)
	t.Setenv("AEGIS_ADMIN_API_KEY", validAdmin)
	t.Setenv("AEGIS_PUBLIC_DIRECTORY_ENABLED", "true")
	t.Setenv("AEGIS_ATOM_FEEDS_ENABLED", "true")
	optedIn, err := config.LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv opt-in: %v", err)
	}
	if optedIn.DisallowPublicDirectory || optedIn.DisallowAtomFeeds {
		t.Fatalf("expected explicit =true to enable public directory and Atom feeds")
	}
}
