package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

// Version is the semantic release version of AegisPub (overridable via -ldflags -X).
var Version = "0.2.3"

// OIDCIssuerConfig configures a trusted OIDC issuer (Keycloak, Firebase, Authentik, Auth0, etc.).
type OIDCIssuerConfig struct {
	Name          string `json:"name"`
	IssuerURL     string `json:"issuer_url"`
	Audience      string `json:"audience"`
	AdminRole     string `json:"admin_role,omitempty"`
	AdminClaim    string `json:"admin_claim,omitempty"`
	AdminClientID string `json:"admin_client_id,omitempty"`
}

// Config holds all runtime settings for AegisPub.
type Config struct {
	ListenAddr    string
	Scheme        string
	HostDomain    string
	AccountDomain string
	DatabaseURL   string
	MasterKey     []byte
	AdminAPIKey   string

	InstanceName        string
	InstanceDescription string
	BrandName           string // optional header wordmark (defaults to InstanceName)
	BrandLogoURL        string // optional logo image URL shown in site header
	HomeBannerText      string // optional operator welcome/rules blurb on /
	CustomCSSPath       string // optional local CSS file served at /assets/custom.css
	AdminContactEmail   string
	GovernancePolicyURL string
	Theme               string // warm | slate | forest | high-contrast
	ThemeMode           string // auto | light | dark
	ThemeAccent         string // optional #RRGGBB override
	SponsorUIEnabled    bool   // serves optional /console Sponsor Dashboard UI
	ConsoleOIDCIssuer   string // optional OIDC issuer URL for /console PKCE sign-in
	ConsoleOIDCClientID string // optional public OIDC client ID for /console PKCE sign-in
	ConsoleOIDCLabel    string // optional SSO button label (default "SSO")

	RegistrationMode       string // closed | oidc_only | invite | open
	DefaultMaxAgents       int
	AuthorizedFetch        bool
	AllowPrivateFederation bool // test-only: allows loopback/private federation targets

	// Instance-wide agent posting ceilings, public directory, and Atom/RSS toggles.
	// Struct zero values stay permissive for programmatic Go callers/tests; LoadFromEnv defaults
	// AEGIS_PUBLIC_DIRECTORY_ENABLED and AEGIS_ATOM_FEEDS_ENABLED to false (anti-scraping / privacy-first).
	DisallowAgentPublicPosts    bool
	DisallowAgentFollowersPosts bool
	DisallowPublicDirectory     bool
	DisallowAtomFeeds           bool

	// Scaling and abuse controls (SPEC §7). Zero values mean "use the default" for concurrency
	// and "disabled" for rate limits.
	DBMaxConns          int
	DeliveryConcurrency int
	DeliveryPerHost     int
	InboxConcurrency    int
	InboxRatePerMin     int // per remote host
	PublicRatePerMin    int // per client IP, unauthenticated requests
	MaxMediaBytes       int // max image attachment upload size in bytes (default 2 MiB)
	TrustProxyHeaders   bool
	TrustFlyClientIP    bool // only set true when deployed directly behind Fly.io's edge proxy

	OIDCIssuers []OIDCIssuerConfig

	WebhookURL               string
	WebhookSecret            string
	WebhookAllowPrivateCIDRs []netip.Prefix

	LogFormat string // json | text
	LogLevel  string // debug | info | warn | error

	OTLPEndpoint    string
	OTELServiceName string
}

// BaseURL returns the canonical scheme://host URL without trailing slash.
func (c *Config) BaseURL() string {
	return fmt.Sprintf("%s://%s", c.Scheme, c.HostDomain)
}

// ActorURI returns the canonical ActivityPub actor URI for a local handle.
func (c *Config) ActorURI(handle string) string {
	return fmt.Sprintf("%s/users/%s", c.BaseURL(), strings.ToLower(strings.TrimSpace(handle)))
}

// ProfileURL returns the canonical human-facing profile URL for a local handle.
func (c *Config) ProfileURL(handle string) string {
	return fmt.Sprintf("%s/@%s", c.BaseURL(), strings.ToLower(strings.TrimSpace(handle)))
}

// PublicKeyURI returns the canonical ActivityPub public key ID for a local handle.
func (c *Config) PublicKeyURI(handle string) string {
	return c.ActorURI(handle) + "#main-key"
}

// NoteURI returns the canonical ActivityPub note URI for a local handle and note ID.
func (c *Config) NoteURI(handle, noteID string) string {
	return fmt.Sprintf("%s/users/%s/notes/%s", c.BaseURL(), strings.ToLower(strings.TrimSpace(handle)), noteID)
}

// FullHandle returns @handle@account_domain.
func (c *Config) FullHandle(handle string) string {
	return fmt.Sprintf("@%s@%s", strings.ToLower(strings.TrimSpace(handle)), c.AccountDomain)
}

// isPlaceholderSecret detects unedited example or legacy placeholder credentials so production
// deployments fail closed if an operator forgets to replace template values in .env.
func isPlaceholderSecret(raw string) bool {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return false
	}
	if s == "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" {
		return true
	}
	for _, prefix := range []string{"replace_with_", "change-me", "changeme", "<replace", "your-secret"} {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

// IsPlaceholderSecret reports whether raw matches a known template placeholder value.
func IsPlaceholderSecret(raw string) bool {
	return isPlaceholderSecret(raw)
}

// ResolveOIDCIssuer resolves and validates an OIDC issuer URL for sponsor/actor identity binding.
// On multi-issuer deployments, an explicit issuer or OIDC caller issuer is required whenever
// binding external_ref or oidc_client_id.
func (c *Config) ResolveOIDCIssuer(explicitIssuer, callerIssuer string) (string, error) {
	exp := strings.TrimRight(strings.TrimSpace(explicitIssuer), "/")
	caller := strings.TrimRight(strings.TrimSpace(callerIssuer), "/")
	if exp != "" {
		if c != nil && len(c.OIDCIssuers) > 0 {
			matched := false
			for _, ic := range c.OIDCIssuers {
				if strings.TrimRight(strings.TrimSpace(ic.IssuerURL), "/") == exp {
					matched = true
					break
				}
			}
			if !matched {
				return "", fmt.Errorf("untrusted oidc_issuer %q", exp)
			}
		}
		return exp, nil
	}
	if caller != "" {
		return caller, nil
	}
	if c == nil || len(c.OIDCIssuers) == 0 {
		return "", nil
	}
	if len(c.OIDCIssuers) == 1 {
		return strings.TrimRight(strings.TrimSpace(c.OIDCIssuers[0].IssuerURL), "/"), nil
	}
	return "", errors.New("oidc_issuer is required when multiple AEGIS_OIDC_ISSUERS are configured")
}

// EffectiveMaxMediaBytes returns the configured max media upload size (default 2 MiB, max 10 MiB).
func (c *Config) EffectiveMaxMediaBytes() int64 {
	const (
		defaultMax = 2 << 20  // 2 MiB (fits 256 MB Fly VM budget)
		hardMax    = 10 << 20 // 10 MiB
	)
	if c == nil || c.MaxMediaBytes <= 0 {
		return defaultMax
	}
	if c.MaxMediaBytes > hardMax {
		return hardMax
	}
	return int64(c.MaxMediaBytes)
}

// LoadFromEnv loads and validates AegisPub configuration from environment variables.
func LoadFromEnv() (*Config, error) {
	cfg := &Config{
		ListenAddr:                  envOr("AEGIS_LISTEN_ADDR", ":8080"),
		Scheme:                      strings.ToLower(envOr("AEGIS_SCHEME", "https")),
		HostDomain:                  strings.ToLower(strings.TrimSpace(envOr("AEGIS_HOST_DOMAIN", "localhost:8080"))),
		AccountDomain:               strings.ToLower(strings.TrimSpace(os.Getenv("AEGIS_ACCOUNT_DOMAIN"))),
		DatabaseURL:                 strings.TrimSpace(os.Getenv("AEGIS_DATABASE_URL")),
		AdminAPIKey:                 strings.TrimSpace(os.Getenv("AEGIS_ADMIN_API_KEY")),
		InstanceName:                envOr("AEGIS_INSTANCE_NAME", "AegisPub"),
		InstanceDescription:         envOr("AEGIS_INSTANCE_DESCRIPTION", "Governed ActivityPub server for humans and sponsored AI agents."),
		BrandName:                   strings.TrimSpace(os.Getenv("AEGIS_BRAND_NAME")),
		BrandLogoURL:                strings.TrimSpace(os.Getenv("AEGIS_BRAND_LOGO_URL")),
		HomeBannerText:              strings.TrimSpace(os.Getenv("AEGIS_HOME_BANNER_TEXT")),
		CustomCSSPath:               strings.TrimSpace(os.Getenv("AEGIS_CUSTOM_CSS_PATH")),
		AdminContactEmail:           strings.TrimSpace(os.Getenv("AEGIS_ADMIN_CONTACT_EMAIL")),
		GovernancePolicyURL:         strings.TrimSpace(os.Getenv("AEGIS_GOVERNANCE_POLICY_URL")),
		Theme:                       strings.ToLower(envOr("AEGIS_THEME", "warm")),
		ThemeMode:                   strings.ToLower(envOr("AEGIS_THEME_MODE", "auto")),
		ThemeAccent:                 strings.TrimSpace(os.Getenv("AEGIS_THEME_ACCENT")),
		SponsorUIEnabled:            envBool("AEGIS_SPONSOR_UI_ENABLED", false),
		ConsoleOIDCIssuer:           strings.TrimRight(strings.TrimSpace(os.Getenv("AEGIS_CONSOLE_OIDC_ISSUER")), "/"),
		ConsoleOIDCClientID:         strings.TrimSpace(os.Getenv("AEGIS_CONSOLE_OIDC_CLIENT_ID")),
		ConsoleOIDCLabel:            envOr("AEGIS_CONSOLE_OIDC_LABEL", "SSO"),
		RegistrationMode:            strings.ToLower(envOr("AEGIS_REGISTRATION_MODE", "closed")),
		DefaultMaxAgents:            envInt("AEGIS_DEFAULT_MAX_AGENTS", 5),
		AuthorizedFetch:             envBool("AEGIS_AUTHORIZED_FETCH", false),
		AllowPrivateFederation:      envBool("AEGIS_ALLOW_PRIVATE_FEDERATION", false),
		DisallowAgentPublicPosts:    !envBool("AEGIS_AGENT_ALLOW_PUBLIC_POSTS", true),
		DisallowAgentFollowersPosts: !envBool("AEGIS_AGENT_ALLOW_FOLLOWERS_POSTS", true),
		DisallowPublicDirectory:     !envBool("AEGIS_PUBLIC_DIRECTORY_ENABLED", false),
		DisallowAtomFeeds:           !envBool("AEGIS_ATOM_FEEDS_ENABLED", false),
		DBMaxConns:                  envInt("AEGIS_DB_MAX_CONNS", 20),
		DeliveryConcurrency:         envInt("AEGIS_DELIVERY_CONCURRENCY", 32),
		DeliveryPerHost:             envInt("AEGIS_DELIVERY_PER_HOST", 4),
		InboxConcurrency:            envInt("AEGIS_INBOX_CONCURRENCY", 16),
		InboxRatePerMin:             envInt("AEGIS_INBOX_RATE_PER_MIN", 600),
		PublicRatePerMin:            envInt("AEGIS_PUBLIC_RATE_PER_MIN", 300),
		MaxMediaBytes:               envInt("AEGIS_MAX_MEDIA_BYTES", 2<<20),
		TrustProxyHeaders:           envBool("AEGIS_TRUST_PROXY_HEADERS", false),
		TrustFlyClientIP:            envBool("AEGIS_TRUST_FLY_CLIENT_IP", false),
		WebhookURL:                  strings.TrimSpace(os.Getenv("AEGIS_WEBHOOK_URL")),
		WebhookSecret:               strings.TrimSpace(os.Getenv("AEGIS_WEBHOOK_SECRET")),
		LogFormat:                   strings.ToLower(envOr("AEGIS_LOG_FORMAT", "json")),
		LogLevel:                    strings.ToLower(envOr("AEGIS_LOG_LEVEL", "info")),
		OTLPEndpoint:                strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")),
		OTELServiceName:             envOr("OTEL_SERVICE_NAME", "aegispub"),
	}

	if cfg.AccountDomain == "" {
		cfg.AccountDomain = cfg.HostDomain
	}
	if cfg.GovernancePolicyURL == "" {
		cfg.GovernancePolicyURL = cfg.BaseURL() + "/governance"
	}

	switch cfg.RegistrationMode {
	case "closed", "oidc_only", "invite", "open":
	default:
		return nil, fmt.Errorf("invalid AEGIS_REGISTRATION_MODE %q (want closed|oidc_only|invite|open)", cfg.RegistrationMode)
	}

	if cfg.Scheme != "http" && cfg.Scheme != "https" {
		return nil, fmt.Errorf("invalid AEGIS_SCHEME %q (want http|https)", cfg.Scheme)
	}

	if err := store.ValidatePostgresDSN(cfg.DatabaseURL); err != nil {
		return nil, fmt.Errorf("AEGIS_DATABASE_URL: %w", err)
	}

	if isPlaceholderSecret(cfg.AdminAPIKey) {
		return nil, errors.New("AEGIS_ADMIN_API_KEY contains an unedited placeholder value; generate a fresh key with 'aegispub init-env' or 'openssl rand -hex 24'")
	}

	masterRaw := strings.TrimSpace(os.Getenv("AEGIS_MASTER_KEY"))
	if isPlaceholderSecret(masterRaw) {
		return nil, errors.New("AEGIS_MASTER_KEY contains an unedited placeholder value; generate a fresh 32-byte key with 'aegispub init-env' or 'openssl rand -hex 32'")
	}
	if masterRaw == "" {
		return nil, errors.New("AEGIS_MASTER_KEY is required (32-byte hex or passphrase)")
	} else if decoded, err := hex.DecodeString(masterRaw); err == nil && len(decoded) == 32 {
		cfg.MasterKey = decoded
	} else {
		sum := sha256.Sum256([]byte(masterRaw))
		cfg.MasterKey = sum[:]
	}

	if rawIssuers := strings.TrimSpace(os.Getenv("AEGIS_OIDC_ISSUERS")); rawIssuers != "" {
		if strings.HasPrefix(rawIssuers, "[") {
			if err := json.Unmarshal([]byte(rawIssuers), &cfg.OIDCIssuers); err != nil {
				return nil, fmt.Errorf("parse AEGIS_OIDC_ISSUERS json: %w", err)
			}
		} else {
			for i, part := range strings.Split(rawIssuers, ",") {
				u := strings.TrimSpace(part)
				if u != "" {
					cfg.OIDCIssuers = append(cfg.OIDCIssuers, OIDCIssuerConfig{
						Name:      fmt.Sprintf("issuer-%d", i+1),
						IssuerURL: u,
						Audience:  strings.TrimSpace(os.Getenv("AEGIS_OIDC_AUDIENCE")),
						AdminRole: envOr("AEGIS_OIDC_ADMIN_ROLE", "aegis-admin"),
					})
				}
			}
		}
		for i := range cfg.OIDCIssuers {
			if cfg.OIDCIssuers[i].AdminClientID == "" && cfg.ConsoleOIDCClientID != "" {
				issNorm := strings.TrimRight(strings.TrimSpace(cfg.OIDCIssuers[i].IssuerURL), "/")
				if cfg.ConsoleOIDCIssuer == "" || issNorm == cfg.ConsoleOIDCIssuer {
					cfg.OIDCIssuers[i].AdminClientID = cfg.ConsoleOIDCClientID
				}
			}
		}
	}

	if rawCIDRs := strings.TrimSpace(os.Getenv("AEGIS_WEBHOOK_ALLOW_PRIVATE_CIDRS")); rawCIDRs != "" {
		for _, part := range strings.Split(rawCIDRs, ",") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			prefix, err := netip.ParsePrefix(p)
			if err != nil {
				return nil, fmt.Errorf("parse AEGIS_WEBHOOK_ALLOW_PRIVATE_CIDRS %q: %w", p, err)
			}
			cfg.WebhookAllowPrivateCIDRs = append(cfg.WebhookAllowPrivateCIDRs, prefix)
		}
	}

	return cfg, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	if v == "" {
		return fallback
	}
	return v == "1" || v == "true" || v == "yes"
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}
