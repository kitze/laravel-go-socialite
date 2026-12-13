package socialite

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// DefaultGitLabURL is the default SaaS GitLab base URL.
	DefaultGitLabURL = "https://gitlab.com"
	// DefaultStateCookieName is the default cookie used for OAuth CSRF state + PKCE verifier.
	DefaultStateCookieName = "socialite_oauth_state"
	// DefaultStateTTL is how long an in-flight OAuth state cookie remains valid.
	DefaultStateTTL = 10 * time.Minute
	// DefaultHTTPTimeout is the outbound HTTP timeout for token exchange and profile requests.
	DefaultHTTPTimeout = 15 * time.Second
)

var disableSentinels = map[string]struct{}{
	"none":     {},
	"off":      {},
	"false":    {},
	"disabled": {},
}

// ProviderCredentials configures client credentials and optional endpoint overrides for a provider.
type ProviderCredentials struct {
	ClientID     string
	ClientSecret string
	RedirectURI  string
	Scopes       []string

	// Optional URL overrides (primarily for self-hosted instances or httptest servers).
	AuthorizeURL string
	TokenURL     string
	UserURL      string
	EmailsURL    string
}

// String redacts ClientSecret.
func (p ProviderCredentials) String() string {
	secret := ""
	if strings.TrimSpace(p.ClientSecret) != "" {
		secret = "[REDACTED]"
	}
	return fmt.Sprintf("ProviderCredentials{ClientID:%q, ClientSecret:%q, RedirectURI:%q}", p.ClientID, secret, p.RedirectURI)
}

// GoString redacts ClientSecret for %#v formatting.
func (p ProviderCredentials) GoString() string {
	return p.String()
}

// Config configures the Socialite OAuth2 & account-linking package.
type Config struct {
	// TrustedEmailLinkingProviders is a comma-separated allowlist of providers permitted to
	// auto-link to an existing verified local account by verified email. Defaults to empty
	// (fail closed, opt-in). For self-hosted GitLab, use "gitlab:<host>" or "gitlab:<host>:<port>".
	TrustedEmailLinkingProviders string

	// StoreTokens controls whether OAuth access/refresh tokens are encrypted and persisted
	// in SocialAccount records. Disabled by default.
	StoreTokens bool

	// AllowRegistration controls whether social login may create new local user accounts when
	// no existing link or trusted verified email matches. Enabled by default.
	AllowRegistration bool

	// RegisterExtraDrivers controls whether Discord, GitLab, Linear, and X are registered
	// alongside GitHub and Google. Enabled by default.
	RegisterExtraDrivers bool

	// GitLabURL is the base URL for GitLab OAuth (default "https://gitlab.com").
	// Must use https:// unless AllowInsecureGitLabURL is enabled on a loopback host.
	GitLabURL string

	// AllowInsecureGitLabURL allows plain http:// for GitLabURL ONLY on loopback hosts
	// (localhost, 127.0.0.0/8, ::1) for local development and tests.
	AllowInsecureGitLabURL bool

	// StateCookieName is the cookie name carrying signed OAuth CSRF state and PKCE verifier.
	StateCookieName string

	// StateSecret signs state cookies with HMAC-SHA256. When empty inside a Laravel app,
	// Register derives it from APP_KEY.
	StateSecret string

	// StateTTL is how long an OAuth state cookie remains valid (default 10m).
	StateTTL time.Duration

	// CookieSecure forces the Secure flag on the state cookie. When nil, derived from APP_URL.
	CookieSecure *bool

	// AppURL is used to resolve relative redirect URIs and default CookieSecure.
	AppURL string

	// Providers holds per-provider credentials keyed by lowercase provider name
	// ("github", "google", "discord", "gitlab", "linear", "x", or custom names).
	Providers map[string]ProviderCredentials

	// CustomSpecs registers additional custom OAuth2 ProviderSpec implementations.
	CustomSpecs map[string]ProviderSpec

	// Store persists social account links. Defaults to an in-memory MemoryAccountStore.
	Store AccountStore

	// RunInTransaction optionally executes ResolveLogin's lookup, user creation, and account linking
	// inside a single database transaction. The callback receives a transaction-bound context that is
	// passed to both AccountStore operations and ResolveLogin callbacks. When nil, ResolveLogin checks
	// whether Store implements TransactionalAccountStore.
	RunInTransaction func(ctx context.Context, fn func(ctx context.Context) error) error

	// TokenCipher encrypts/decrypts OAuth tokens when StoreTokens is true.
	// When nil, Register uses Laravel's crypt package (or an AES-GCM cipher derived from StateSecret).
	TokenCipher TokenCipher

	// HTTPClient overrides the outbound HTTP client used for token exchange and user profile calls.
	HTTPClient *http.Client

	// Now overrides the clock for deterministic testing.
	Now func() time.Time
}

// DefaultConfig returns safe fail-closed defaults matching laravel-rust-socialite.
func DefaultConfig() Config {
	return Config{
		TrustedEmailLinkingProviders: "",
		StoreTokens:                  false,
		AllowRegistration:            true,
		RegisterExtraDrivers:         true,
		GitLabURL:                    DefaultGitLabURL,
		AllowInsecureGitLabURL:       false,
		StateCookieName:              DefaultStateCookieName,
		StateTTL:                     DefaultStateTTL,
		Providers:                    make(map[string]ProviderCredentials),
		CustomSpecs:                  make(map[string]ProviderSpec),
	}
}

// Validate checks all configuration invariants (fail-closed).
func (c *Config) Validate() error {
	if _, err := c.ValidatedGitLabURL(); err != nil {
		return wrapError(ErrInvalidConfig, err.Error(), nil)
	}

	whole := strings.ToLower(strings.TrimSpace(c.TrustedEmailLinkingProviders))
	if whole != "" {
		if _, isSentinel := disableSentinels[whole]; !isSentinel {
			rawTokens := strings.Split(whole, ",")
			for _, tok := range rawTokens {
				tok = strings.TrimSpace(tok)
				if tok == "" {
					continue
				}
				if _, isSent := disableSentinels[tok]; isSent {
					return wrapError(ErrInvalidConfig, "SOCIALITE_TRUSTED_EMAIL_LINKING_PROVIDERS cannot mix disable sentinels with provider names", nil)
				}
				if !isValidTrustedProviderToken(tok) {
					return wrapError(ErrInvalidConfig, fmt.Sprintf("invalid trusted email-linking provider entry: %q", tok), nil)
				}
			}
		}
	}

	if c.StateTTL < 0 {
		return wrapError(ErrInvalidConfig, "StateTTL must be non-negative", nil)
	}

	return nil
}

// TrustedEmailLinkingProviderList returns the normalized, deduplicated allowlist of trusted providers.
// Always fails closed (empty slice) when blank, set to a disable sentinel, or mixed with one.
func (c *Config) TrustedEmailLinkingProviderList() []string {
	whole := strings.ToLower(strings.TrimSpace(c.TrustedEmailLinkingProviders))
	if whole == "" {
		return nil
	}
	if _, isSentinel := disableSentinels[whole]; isSentinel {
		return nil
	}

	parts := strings.Split(whole, ",")
	tokens := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, isSent := disableSentinels[p]; isSent {
			return nil
		}
		tokens = append(tokens, p)
	}

	seen := make(map[string]struct{}, len(tokens))
	out := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		if isValidTrustedProviderToken(tok) {
			if _, ok := seen[tok]; !ok {
				seen[tok] = struct{}{}
				out = append(out, tok)
			}
		}
	}
	return out
}

// IsTrustedForEmailLinking returns true ONLY when TrustedEmailLinkingProviders explicitly
// contains providerKey (case-insensitive). Always fails closed on empty config or input.
func (c *Config) IsTrustedForEmailLinking(providerKey string) bool {
	norm := strings.ToLower(strings.TrimSpace(providerKey))
	if norm == "" {
		return false
	}
	for _, trusted := range c.TrustedEmailLinkingProviderList() {
		if trusted == norm {
			return true
		}
	}
	return false
}

// ValidatedGitLabURL validates and normalizes GitLabURL according to AllowInsecureGitLabURL.
func (c *Config) ValidatedGitLabURL() (string, error) {
	raw := c.GitLabURL
	if strings.TrimSpace(raw) == "" {
		raw = DefaultGitLabURL
	}
	return ValidateBaseURLWithPolicy(raw, c.AllowInsecureGitLabURL)
}

// GitLabProviderKey returns the canonical issuer-bound provider key for the configured GitLab instance:
// "gitlab" for https://gitlab.com, or "gitlab:<host>" / "gitlab:<host>:<port>" for self-hosted instances.
func (c *Config) GitLabProviderKey() (string, error) {
	validated, err := c.ValidatedGitLabURL()
	if err != nil {
		return "", err
	}
	return GitLabProviderKeyForURL(validated), nil
}

// GitLabProviderKeyForURL computes the canonical issuer-bound provider key from a validated GitLab URL.
func GitLabProviderKeyForURL(validatedURL string) string {
	if strings.EqualFold(validatedURL, DefaultGitLabURL) {
		return ProviderGitLab
	}
	parsed, err := url.Parse(validatedURL)
	if err == nil && parsed.Hostname() != "" {
		host := strings.ToLower(parsed.Hostname())
		if port := parsed.Port(); port != "" {
			return fmt.Sprintf("gitlab:%s:%s", host, port)
		}
		return fmt.Sprintf("gitlab:%s", host)
	}
	return "gitlab:" + validatedURL
}

// ValidateBaseURL strictly validates a base URL requiring https://, no embedded credentials,
// and no query or fragment.
func ValidateBaseURL(raw string) (string, error) {
	return ValidateBaseURLWithPolicy(raw, false)
}

// ValidateBaseURLWithPolicy validates a base URL requiring https://, or allowing http:// ONLY
// on loopback hosts when allowInsecureLoopback is true.
func ValidateBaseURLWithPolicy(raw string, allowInsecureLoopback bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("base URL must not be empty")
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return "", fmt.Errorf("base URL must not contain control characters")
		}
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid base URL: %w", err)
	}
	if parsed.User != nil {
		return "", fmt.Errorf("base URL must not embed credentials")
	}
	if parsed.Hostname() == "" {
		return "", fmt.Errorf("base URL must include a host")
	}
	if parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", fmt.Errorf("base URL must not contain query parameters or fragments")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
	case "http":
		if !allowInsecureLoopback || !isLoopbackHost(parsed.Hostname()) {
			return "", fmt.Errorf("plain HTTP base URL is only permitted for loopback hosts when SOCIALITE_ALLOW_INSECURE_GITLAB_URL=true")
		}
	default:
		return "", fmt.Errorf("base URL scheme %q is not allowed; expected https", parsed.Scheme)
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isValidTrustedProviderToken(token string) bool {
	if len(token) == 0 || len(token) > 255 {
		return false
	}
	for i := 0; i < len(token); i++ {
		b := token[i]
		if (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-' || b == ':' || b == '.' {
			continue
		}
		return false
	}
	return true
}

func (c *Config) normalizedStateCookieName() string {
	trimmed := strings.TrimSpace(c.StateCookieName)
	if trimmed == "" || len(trimmed) > 64 {
		return DefaultStateCookieName
	}
	for i := 0; i < len(trimmed); i++ {
		b := trimmed[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-') {
			return DefaultStateCookieName
		}
	}
	return trimmed
}

func (c *Config) effectiveStateTTL() time.Duration {
	if c.StateTTL <= 0 {
		return DefaultStateTTL
	}
	return c.StateTTL
}
