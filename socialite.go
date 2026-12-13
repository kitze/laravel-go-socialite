// Package socialite provides OAuth 2.0 PKCE (S256) authentication, CSRF state cookies,
// GitHub/Google/Discord/GitLab/Linear/X user profile fetchers (including GitHub /user/emails
// verified email resolution), and hardened social account linking for Laravel for Go.
package socialite

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/cookie"
	"go.laravel.com/crypt"
	"go.laravel.com/web"
)

// AuthOption customizes an OAuth authorization redirect.
type AuthOption func(*authOptions)

type authOptions struct {
	scopes      []string
	params      map[string]string
	redirectURI string
}

// WithScopes adds additional OAuth scopes for a single authorization redirect.
func WithScopes(scopes ...string) AuthOption {
	return func(o *authOptions) {
		o.scopes = append(o.scopes, scopes...)
	}
}

// WithParam adds an extra non-reserved authorization query parameter (e.g. prompt=consent).
func WithParam(key, value string) AuthOption {
	return func(o *authOptions) {
		if o.params == nil {
			o.params = make(map[string]string)
		}
		o.params[key] = value
	}
}

// WithRedirectURI overrides the redirect URI for a single authorization flow.
func WithRedirectURI(uri string) AuthOption {
	return func(o *authOptions) {
		o.redirectURI = uri
	}
}

type laravelCryptCipher struct{}

func (laravelCryptCipher) Encrypt(ctx context.Context, plaintext string) (string, error) {
	return crypt.EncryptString(ctx, plaintext)
}

func (laravelCryptCipher) Decrypt(ctx context.Context, ciphertext string) (string, error) {
	return crypt.DecryptString(ctx, ciphertext)
}

type identityLockKey struct {
	provider       string
	issuer         string
	providerUserID string
}

type identityLockEntry struct {
	sem  chan struct{}
	refs int
}

type heldIdentityLocksKey struct{}

type heldIdentityLock struct {
	svc *Socialite
	key identityLockKey
}

// Socialite is the Laravel package & service managing OAuth 2.0 PKCE flows and linked accounts.
type Socialite struct {
	configure []func(*Config)

	mu         sync.RWMutex
	cfg        Config
	specs      map[string]ProviderSpec
	store      AccountStore
	cipher     TokenCipher
	httpClient *http.Client
	stateKey   string
	nowFn      func() time.Time

	idLocksMu sync.Mutex
	idLocks   map[identityLockKey]*identityLockEntry
}

// New creates a new Socialite package. Each configure callback modifies the settings read from
// the application's environment during Register (or from defaults when used standalone via NewService).
func New(configure ...func(*Config)) *Socialite {
	return &Socialite{configure: configure}
}

// NewService creates and validates a standalone Socialite service without booting a full Laravel app.
func NewService(cfg Config) (*Socialite, error) {
	s := &Socialite{}
	if err := s.init(cfg, false); err != nil {
		return nil, err
	}
	return s, nil
}

// Register installs Socialite into a Laravel application.
func (s *Socialite) Register(app *laravel.Registrar) error {
	env := app.Env()
	appCfg := app.Config()

	cfg := DefaultConfig()
	cfg.TrustedEmailLinkingProviders = env.String("SOCIALITE_TRUSTED_EMAIL_LINKING_PROVIDERS", "")
	cfg.StoreTokens = env.Bool("SOCIALITE_STORE_TOKENS", false)
	cfg.AllowRegistration = env.Bool("SOCIALITE_ALLOW_REGISTRATION", true)
	cfg.RegisterExtraDrivers = env.Bool("SOCIALITE_REGISTER_EXTRA_DRIVERS", true)
	cfg.GitLabURL = env.String("SOCIALITE_GITLAB_URL", DefaultGitLabURL)
	cfg.AllowInsecureGitLabURL = env.Bool("SOCIALITE_ALLOW_INSECURE_GITLAB_URL", false)
	cfg.StateCookieName = env.String("SOCIALITE_STATE_COOKIE_NAME", DefaultStateCookieName)
	cfg.StateSecret = env.String("SOCIALITE_STATE_SECRET", "")
	if ttlSecs := env.Int("SOCIALITE_STATE_TTL_SECS", int(DefaultStateTTL.Seconds())); ttlSecs > 0 {
		cfg.StateTTL = time.Duration(ttlSecs) * time.Second
	}
	cfg.AppURL = appCfg.App.URL

	readProvider := func(name, prefix string) {
		id := env.String(prefix+"_CLIENT_ID", "")
		secret := env.String(prefix+"_CLIENT_SECRET", "")
		redirect := env.String(prefix+"_REDIRECT_URI", "")
		if id != "" || secret != "" || redirect != "" {
			cfg.Providers[name] = ProviderCredentials{
				ClientID:     id,
				ClientSecret: secret,
				RedirectURI:  redirect,
			}
		}
	}
	readProvider(ProviderGitHub, "GITHUB")
	readProvider(ProviderGoogle, "GOOGLE")
	readProvider(ProviderDiscord, "DISCORD")
	readProvider(ProviderGitLab, "GITLAB")
	readProvider(ProviderLinear, "LINEAR")
	readProvider(ProviderX, "X")

	for _, fn := range s.configure {
		if fn != nil {
			fn(&cfg)
		}
	}

	if strings.TrimSpace(cfg.StateSecret) == "" {
		cfg.StateSecret = appCfg.App.Key
	}

	if err := s.init(cfg, true); err != nil {
		return err
	}

	app.Services(s)
	return nil
}

// From returns the Socialite service installed in ctx's Laravel application.
func From(ctx context.Context) *Socialite {
	return laravel.ServicesOf[*Socialite](ctx)
}

func (s *Socialite) init(cfg Config, inLaravel bool) error {
	if cfg.Providers == nil {
		cfg.Providers = make(map[string]ProviderCredentials)
	}
	if cfg.CustomSpecs == nil {
		cfg.CustomSpecs = make(map[string]ProviderSpec)
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	gitlabURL, err := cfg.ValidatedGitLabURL()
	if err != nil {
		return wrapError(ErrInvalidConfig, err.Error(), nil)
	}

	specs := make(map[string]ProviderSpec)
	specs[ProviderGitHub] = githubSpec(cfg.Providers[ProviderGitHub])
	specs[ProviderGoogle] = googleSpec(cfg.Providers[ProviderGoogle])
	if cfg.RegisterExtraDrivers {
		specs[ProviderDiscord] = discordSpec(cfg.Providers[ProviderDiscord])
		specs[ProviderGitLab] = gitlabSpec(gitlabURL, cfg.Providers[ProviderGitLab])
		specs[ProviderLinear] = linearSpec(cfg.Providers[ProviderLinear])
		specs[ProviderX] = xSpec(cfg.Providers[ProviderX])
	}
	seenCustom := make(map[string]struct{}, len(cfg.CustomSpecs))
	normalizedCustom := make(map[string]ProviderSpec, len(cfg.CustomSpecs))
	for name, spec := range cfg.CustomSpecs {
		norm, err := normalizeProvider(name)
		if err != nil {
			return wrapError(ErrInvalidConfig, "invalid custom provider name", err)
		}
		if _, exists := seenCustom[norm]; exists {
			return wrapError(ErrInvalidConfig, "duplicate normalized custom provider: "+norm, nil)
		}
		seenCustom[norm] = struct{}{}
		spec = cloneProviderSpec(spec)
		spec.Name = norm
		specs[norm] = spec
		normalizedCustom[norm] = cloneProviderSpec(spec)
	}

	store := cfg.Store
	if store == nil {
		store = NewMemoryAccountStore()
	}

	stateKey := strings.TrimSpace(cfg.StateSecret)
	if stateKey == "" {
		if !inLaravel && cfg.StoreTokens && cfg.Store != nil && cfg.TokenCipher == nil {
			return wrapError(ErrInvalidConfig, "StateSecret or TokenCipher is required when StoreTokens is enabled with a custom Store", nil)
		}
		// Ephemeral per-process fallback secret if standalone caller omitted StateSecret.
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return err
		}
		stateKey = hex.EncodeToString(buf)
	}

	tokCipher := cfg.TokenCipher
	if tokCipher == nil {
		if inLaravel {
			tokCipher = laravelCryptCipher{}
		} else {
			tokCipher = NewAESGCMTokenCipher(stateKey)
		}
	}

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: DefaultHTTPTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	clonedCfg := cloneConfig(cfg)
	clonedCfg.CustomSpecs = normalizedCustom
	clonedSpecs := make(map[string]ProviderSpec, len(specs))
	for k, sp := range specs {
		clonedSpecs[k] = cloneProviderSpec(sp)
	}

	s.mu.Lock()
	s.cfg = clonedCfg
	s.specs = clonedSpecs
	s.store = store
	s.cipher = tokCipher
	s.httpClient = client
	s.stateKey = stateKey
	s.nowFn = nowFn
	s.mu.Unlock()
	return nil
}

// Config returns a copy of the active Socialite configuration.
func (s *Socialite) Config() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneConfig(s.cfg)
}

// RegisterProvider dynamically adds or replaces a provider specification and optional credentials.
func (s *Socialite) RegisterProvider(name string, spec ProviderSpec, creds *ProviderCredentials) error {
	norm, err := normalizeProvider(name)
	if err != nil {
		return err
	}
	spec = cloneProviderSpec(spec)
	spec.Name = norm
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.specs == nil {
		s.specs = make(map[string]ProviderSpec)
	}
	s.specs[norm] = spec
	if s.cfg.CustomSpecs == nil {
		s.cfg.CustomSpecs = make(map[string]ProviderSpec)
	}
	s.cfg.CustomSpecs[norm] = cloneProviderSpec(spec)
	if creds != nil {
		if s.cfg.Providers == nil {
			s.cfg.Providers = make(map[string]ProviderCredentials)
		}
		s.cfg.Providers[norm] = cloneProviderCredentials(*creds)
	}
	return nil
}

func cloneProviderCredentials(c ProviderCredentials) ProviderCredentials {
	c.Scopes = slices.Clone(c.Scopes)
	return c
}

func cloneProviderSpec(sp ProviderSpec) ProviderSpec {
	sp.DefaultScopes = slices.Clone(sp.DefaultScopes)
	return sp
}

func cloneConfig(cfg Config) Config {
	out := cfg
	if cfg.CookieSecure != nil {
		v := *cfg.CookieSecure
		out.CookieSecure = &v
	}
	if cfg.Providers != nil {
		out.Providers = make(map[string]ProviderCredentials, len(cfg.Providers))
		for k, v := range cfg.Providers {
			out.Providers[k] = cloneProviderCredentials(v)
		}
	}
	if cfg.CustomSpecs != nil {
		out.CustomSpecs = make(map[string]ProviderSpec, len(cfg.CustomSpecs))
		for k, v := range cfg.CustomSpecs {
			out.CustomSpecs[k] = cloneProviderSpec(v)
		}
	}
	return out
}

func (s *Socialite) lockIdentity(ctx context.Context, provider, issuer, providerUserID string) (context.Context, func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	key := identityLockKey{
		provider:       provider,
		issuer:         issuer,
		providerUserID: providerUserID,
	}
	held, _ := ctx.Value(heldIdentityLocksKey{}).([]heldIdentityLock)
	for _, h := range held {
		if h.svc == s && h.key == key {
			return nil, nil, wrapError(ErrCallback, "re-entrant operation on locked social identity", nil)
		}
	}

	s.idLocksMu.Lock()
	if s.idLocks == nil {
		s.idLocks = make(map[identityLockKey]*identityLockEntry)
	}
	entry, ok := s.idLocks[key]
	if !ok {
		entry = &identityLockEntry{sem: make(chan struct{}, 1)}
		s.idLocks[key] = entry
	}
	entry.refs++
	s.idLocksMu.Unlock()

	select {
	case entry.sem <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-entry.sem
			s.releaseIdentityRef(key, entry)
			return nil, nil, err
		}
		nextHeld := make([]heldIdentityLock, len(held)+1)
		copy(nextHeld, held)
		nextHeld[len(held)] = heldIdentityLock{svc: s, key: key}
		lockCtx := context.WithValue(ctx, heldIdentityLocksKey{}, nextHeld)
		var once sync.Once
		unlock := func() {
			once.Do(func() {
				<-entry.sem
				s.releaseIdentityRef(key, entry)
			})
		}
		return lockCtx, unlock, nil
	case <-ctx.Done():
		s.releaseIdentityRef(key, entry)
		return nil, nil, ctx.Err()
	}
}

func (s *Socialite) releaseIdentityRef(key identityLockKey, entry *identityLockEntry) {
	s.idLocksMu.Lock()
	entry.refs--
	if entry.refs == 0 && s.idLocks[key] == entry {
		delete(s.idLocks, key)
	}
	s.idLocksMu.Unlock()
}

// AuthorizeURL builds the provider's OAuth 2.0 PKCE (S256) authorization URL.
func (s *Socialite) AuthorizeURL(provider, state, codeChallenge string, opts ...AuthOption) (string, string, error) {
	spec, creds, err := s.lookupConfiguredProvider(provider)
	if err != nil {
		return "", "", err
	}
	var o authOptions
	for _, fn := range opts {
		if fn != nil {
			fn(&o)
		}
	}

	redirectURI := s.resolveRedirectURI(spec.Name, creds.RedirectURI, o.redirectURI)
	parsed, err := url.Parse(spec.AuthorizeURL)
	if err != nil {
		return "", "", wrapError(ErrInvalidConfig, "invalid authorize URL", err)
	}

	q := parsed.Query()
	q.Set("response_type", "code")
	q.Set("client_id", creds.ClientID)
	if redirectURI != "" {
		q.Set("redirect_uri", redirectURI)
	}
	q.Set("state", state)
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")

	separator := spec.ScopeSeparator
	if separator == "" {
		separator = " "
	}
	scopes := mergeScopes(spec.DefaultScopes, creds.Scopes, o.scopes)
	if len(scopes) > 0 {
		q.Set("scope", strings.Join(scopes, separator))
	}

	for k, v := range o.params {
		switch strings.ToLower(k) {
		case "client_id", "response_type", "redirect_uri", "state", "code_challenge", "code_challenge_method":
			continue
		default:
			q.Set(k, v)
		}
	}

	parsed.RawQuery = q.Encode()
	return parsed.String(), redirectURI, nil
}

// Redirect starts an OAuth 2.0 PKCE (S256) login flow: generates state + PKCE pair,
// stores them in an HMAC-signed HttpOnly SameSite=Lax cookie, and returns a 302 redirect.
func (s *Socialite) Redirect(r *web.Request, provider string, opts ...AuthOption) *web.Response {
	normProvider, err := normalizeProvider(provider)
	if err != nil {
		return web.Fail(err)
	}
	state, err := GenerateState()
	if err != nil {
		return web.Fail(err)
	}
	pkce, err := GeneratePKCE()
	if err != nil {
		return web.Fail(err)
	}

	authURL, redirectURI, err := s.AuthorizeURL(normProvider, state, pkce.Challenge, opts...)
	if err != nil {
		return web.Fail(err)
	}

	s.mu.RLock()
	cfg := s.cfg
	secret := s.stateKey
	nowFn := s.nowFn
	s.mu.RUnlock()
	now := nowFn()

	payload := OAuthStatePayload{
		State:        state,
		CodeVerifier: pkce.Verifier,
		Provider:     normProvider,
		RedirectURI:  redirectURI,
		IssuedAt:     now.Unix(),
	}
	encoded, err := EncodeStateCookie(payload, secret)
	if err != nil {
		return web.Fail(err)
	}

	c := cookie.New(cfg.normalizedStateCookieName(), encoded, cfg.effectiveStateTTL())
	c.Path = "/"
	c.HttpOnly = true
	c.SameSite = http.SameSiteLaxMode
	c.Secure = s.isSecureCookie(r, cfg)

	return web.Redirect(authURL).
		WithCookie(c).
		WithHeader("Cache-Control", "private, no-store")
}

// Callback validates the OAuth callback request (CSRF state cookie, provider binding, TTL, error param),
// exchanges the authorization code with the PKCE verifier, and fetches the user's normalized Profile.
// Callers should also attach ClearStateCookie() to their response (or use CallbackWithClear).
func (s *Socialite) Callback(r *web.Request, provider string) (*Profile, error) {
	normProvider, err := normalizeProvider(provider)
	if err != nil {
		return nil, err
	}

	q := r.URL.Query()
	if oauthErr := strings.TrimSpace(q.Get("error")); oauthErr != "" {
		return nil, wrapError(ErrAccessDenied, sanitizeOAuthErrorCode(oauthErr), nil)
	}

	code := strings.TrimSpace(q.Get("code"))
	queryState := strings.TrimSpace(q.Get("state"))
	if code == "" {
		return nil, ErrMissingCode
	}
	if queryState == "" {
		return nil, ErrInvalidState
	}

	s.mu.RLock()
	cfg := s.cfg
	secret := s.stateKey
	nowFn := s.nowFn
	s.mu.RUnlock()
	now := nowFn()

	rawCookie := r.CookieValue(cfg.normalizedStateCookieName())
	if rawCookie == "" {
		return nil, ErrInvalidState
	}
	payload, ok := DecodeStateCookie(rawCookie, secret, now, cfg.effectiveStateTTL())
	if !ok {
		return nil, ErrInvalidState
	}
	if payload.Provider != normProvider {
		return nil, ErrInvalidState
	}
	if subtle.ConstantTimeCompare([]byte(payload.State), []byte(queryState)) != 1 {
		return nil, ErrInvalidState
	}

	tok, err := s.ExchangeCode(r, normProvider, code, payload.CodeVerifier, payload.RedirectURI)
	if err != nil {
		return nil, err
	}
	profile, err := s.FetchProfile(r, normProvider, tok.AccessToken)
	if err != nil {
		return nil, err
	}
	profile.AccessToken = tok.AccessToken
	profile.RefreshToken = tok.RefreshToken
	profile.ExpiresAt = tok.ExpiresAt
	return profile, nil
}

// ClearStateCookie returns an expired cookie that deletes the OAuth CSRF state cookie.
func (s *Socialite) ClearStateCookie() *http.Cookie {
	s.mu.RLock()
	name := s.cfg.normalizedStateCookieName()
	s.mu.RUnlock()
	c := cookie.Forget(name)
	c.Path = "/"
	return c
}

// ExchangeCode exchanges an authorization code and PKCE verifier at the provider's token endpoint.
func (s *Socialite) ExchangeCode(ctx context.Context, provider, code, codeVerifier, redirectURI string) (*Token, error) {
	spec, creds, err := s.lookupConfiguredProvider(provider)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(code) == "" {
		return nil, ErrMissingCode
	}
	if redirectURI == "" {
		redirectURI = s.resolveRedirectURI(spec.Name, creds.RedirectURI, "")
	}
	s.mu.RLock()
	client := s.httpClient
	nowFn := s.nowFn
	s.mu.RUnlock()
	now := nowFn()
	return exchangeOAuthCode(ctx, client, spec, creds, code, codeVerifier, redirectURI, now.Unix())
}

// FetchProfile fetches the user's normalized Profile from the provider using accessToken.
func (s *Socialite) FetchProfile(ctx context.Context, provider, accessToken string) (*Profile, error) {
	norm, err := normalizeProvider(provider)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	spec, ok := s.specs[norm]
	client := s.httpClient
	s.mu.RUnlock()
	if !ok {
		return nil, wrapError(ErrProviderNotFound, norm, nil)
	}
	if strings.TrimSpace(accessToken) == "" {
		return nil, wrapError(ErrInvalidInput, "access token must not be empty", nil)
	}
	if spec.FetchUser == nil {
		return nil, wrapError(ErrInvalidConfig, "provider has no user fetcher", nil)
	}
	profile, err := spec.FetchUser(ctx, client, accessToken)
	if err != nil {
		var providerErr *Error
		if errors.As(err, &providerErr) {
			return nil, err
		}
		return nil, redactedError(ErrProvider, err)
	}
	if profile == nil {
		return nil, wrapError(ErrProvider, "provider fetcher returned no profile", nil)
	}
	profile.Provider = norm
	if profile.Issuer == "" && spec.Issuer != "" {
		profile.Issuer = spec.Issuer
	}
	return profile, nil
}

// --- Hardened Social Account Linking & Login Resolution ---

type validatedProfile struct {
	provider              string
	issuer                string
	providerUserID        string
	name                  string
	nickname              string
	email                 string
	emailVerified         bool
	avatarURL             string
	accessTokenEncrypted  *EncryptedToken
	refreshTokenEncrypted *EncryptedToken
	expiresAt             *int64
}

func (v *validatedProfile) providerKey() string {
	if v.provider == ProviderGitLab {
		return GitLabProviderKeyForURL(v.issuer)
	}
	return v.provider
}

func (v *validatedProfile) toRegistrationProfile() RegistrationProfile {
	var verified, unverified string
	if v.email != "" {
		if v.emailVerified {
			verified = v.email
		} else {
			unverified = v.email
		}
	}
	return RegistrationProfile{
		Provider:        v.provider,
		Issuer:          v.issuer,
		ProviderUserID:  v.providerUserID,
		Name:            v.name,
		Nickname:        v.nickname,
		VerifiedEmail:   verified,
		UnverifiedEmail: unverified,
		AvatarURL:       v.avatarURL,
	}
}

func (s *Socialite) resolveIssuer(provider, explicitIssuer string) (string, error) {
	s.mu.RLock()
	cfg := s.cfg
	spec, hasSpec := s.specs[provider]
	s.mu.RUnlock()

	explicit := strings.TrimSpace(explicitIssuer)
	if provider == ProviderGitLab {
		var issuer string
		var err error
		if explicit != "" {
			issuer, err = ValidateBaseURLWithPolicy(explicit, cfg.AllowInsecureGitLabURL)
			if err != nil {
				return "", wrapError(ErrInvalidInput, err.Error(), nil)
			}
		} else {
			issuer, err = cfg.ValidatedGitLabURL()
			if err != nil {
				return "", wrapError(ErrInvalidConfig, err.Error(), nil)
			}
		}
		if len(issuer) > maxIssuerBytes {
			return "", wrapError(ErrInvalidConfig, fmt.Sprintf("GitLab issuer URL exceeds %d bytes", maxIssuerBytes), nil)
		}
		return issuer, nil
	}

	if explicit == "" && hasSpec {
		explicit = strings.TrimSpace(spec.Issuer)
	}
	if explicit != "" {
		if len(explicit) > maxIssuerBytes || hasASCIIControl(explicit) {
			return "", wrapError(ErrInvalidInput, fmt.Sprintf("issuer must be at most %d non-control bytes", maxIssuerBytes), nil)
		}
		return explicit, nil
	}
	return "", nil
}

func sanitizeOAuthErrorCode(raw string) string {
	if len(raw) == 0 || len(raw) > 64 {
		return "provider_error"
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		isValid := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-' || b == '.'
		if !isValid {
			return "provider_error"
		}
	}
	return raw
}

func (s *Socialite) validateProfile(ctx context.Context, profile *Profile) (*validatedProfile, error) {
	if profile == nil {
		return nil, wrapError(ErrInvalidInput, "profile must not be nil", nil)
	}
	provider, err := normalizeProvider(profile.Provider)
	if err != nil {
		return nil, err
	}
	issuer, err := s.resolveIssuer(provider, profile.Issuer)
	if err != nil {
		return nil, err
	}
	providerUserID, err := validateProviderUserID(profile.ProviderUserID)
	if err != nil {
		return nil, err
	}
	email, err := validateOptionalEmail(profile.Email)
	if err != nil {
		return nil, err
	}
	emailVerified := profile.EmailVerified && email != ""

	// Cosmetic fields are sanitized/dropped safely rather than failing login.
	name := sanitizeCosmeticText(profile.Name, maxNameBytes)
	nickname := sanitizeCosmeticText(profile.Nickname, maxNicknameBytes)
	avatarURL := sanitizeAvatarURL(profile.AvatarURL)

	s.mu.RLock()
	storeTokens := s.cfg.StoreTokens
	tokCipher := s.cipher
	s.mu.RUnlock()

	var accessEnc, refreshEnc *EncryptedToken
	var expiresAt *int64

	if storeTokens {
		if profile.AccessToken != "" {
			enc, err := tokCipher.Encrypt(ctx, profile.AccessToken)
			if err != nil {
				return nil, redactedError(ErrEncryption, err)
			}
			accessEnc = NewEncryptedToken(enc)
			if profile.ExpiresAt != nil {
				v := *profile.ExpiresAt
				expiresAt = &v
			}
		}
		if profile.RefreshToken != "" {
			enc, err := tokCipher.Encrypt(ctx, profile.RefreshToken)
			if err != nil {
				return nil, redactedError(ErrEncryption, err)
			}
			refreshEnc = NewEncryptedToken(enc)
		}
	}

	return &validatedProfile{
		provider:              provider,
		issuer:                issuer,
		providerUserID:        providerUserID,
		name:                  name,
		nickname:              nickname,
		email:                 email,
		emailVerified:         emailVerified,
		avatarURL:             avatarURL,
		accessTokenEncrypted:  accessEnc,
		refreshTokenEncrypted: refreshEnc,
		expiresAt:             expiresAt,
	}, nil
}

// DecryptAccessToken decrypts a stored access token from a SocialAccount.
func (s *Socialite) DecryptAccessToken(ctx context.Context, account *SocialAccount) (string, error) {
	if account == nil || account.AccessTokenEncrypted == nil {
		return "", nil
	}
	s.mu.RLock()
	c := s.cipher
	s.mu.RUnlock()
	plain, err := c.Decrypt(ctx, account.AccessTokenEncrypted.Ciphertext())
	if err != nil {
		return "", redactedError(ErrEncryption, err)
	}
	return plain, nil
}

// DecryptRefreshToken decrypts a stored refresh token from a SocialAccount.
func (s *Socialite) DecryptRefreshToken(ctx context.Context, account *SocialAccount) (string, error) {
	if account == nil || account.RefreshTokenEncrypted == nil {
		return "", nil
	}
	s.mu.RLock()
	c := s.cipher
	s.mu.RUnlock()
	plain, err := c.Decrypt(ctx, account.RefreshTokenEncrypted.Ciphertext())
	if err != nil {
		return "", redactedError(ErrEncryption, err)
	}
	return plain, nil
}

// FindLink finds a social link for (provider, configured issuer, providerUserID).
func (s *Socialite) FindLink(ctx context.Context, provider, providerUserID string) (*SocialAccount, error) {
	norm, err := normalizeProvider(provider)
	if err != nil {
		return nil, err
	}
	issuer, err := s.resolveIssuer(norm, "")
	if err != nil {
		return nil, err
	}
	uid, err := validateProviderUserID(providerUserID)
	if err != nil {
		return nil, err
	}
	return s.FindLinkWithIssuer(ctx, norm, issuer, uid)
}

// FindLinkWithIssuer finds a social link for an explicit (provider, issuer, providerUserID).
func (s *Socialite) FindLinkWithIssuer(ctx context.Context, provider, issuer, providerUserID string) (*SocialAccount, error) {
	norm, err := normalizeProvider(provider)
	if err != nil {
		return nil, err
	}
	resolvedIssuer, err := s.resolveIssuer(norm, issuer)
	if err != nil {
		return nil, err
	}
	uid, err := validateProviderUserID(providerUserID)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	store := s.store
	s.mu.RUnlock()
	acc, err := store.FindByProviderIdentity(ctx, norm, resolvedIssuer, uid)
	if err != nil {
		return nil, redactedError(ErrStorage, err)
	}
	return acc, nil
}

// ListForUser lists all social account links owned by userID.
func (s *Socialite) ListForUser(ctx context.Context, userID string) ([]SocialAccount, error) {
	uid, err := validateUserID(userID)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	store := s.store
	s.mu.RUnlock()
	list, err := store.ListForUser(ctx, uid)
	if err != nil {
		return nil, redactedError(ErrStorage, err)
	}
	return list, nil
}

// RefreshExistingLink performs an update-only refresh of an existing social link.
// Never resurrects a concurrently deleted/unlinked row.
func (s *Socialite) RefreshExistingLink(ctx context.Context, accountID int64, userID string, profile *Profile) (SocialAccount, error) {
	uid, err := validateUserID(userID)
	if err != nil {
		return SocialAccount{}, err
	}
	validated, err := s.validateProfile(ctx, profile)
	if err != nil {
		return SocialAccount{}, err
	}
	return s.refreshExistingValidated(ctx, accountID, uid, validated)
}

func (s *Socialite) refreshExistingValidated(ctx context.Context, accountID int64, userID string, v *validatedProfile) (SocialAccount, error) {
	s.mu.RLock()
	store := s.store
	storeTokens := s.cfg.StoreTokens
	nowFn := s.nowFn
	s.mu.RUnlock()
	now := nowFn()

	acc, err := store.RefreshExisting(ctx, accountID, userID, RefreshUpdate{
		Provider:       v.provider,
		Issuer:         v.issuer,
		ProviderUserID: v.providerUserID,
		Email:          v.email,
		Nickname:       v.nickname,
		AvatarURL:      v.avatarURL,
		StoreTokens:    storeTokens,
		AccessToken:    v.accessTokenEncrypted,
		RefreshToken:   v.refreshTokenEncrypted,
		ExpiresAt:      v.expiresAt,
		Now:            now,
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return SocialAccount{}, ErrNotFound
		}
		return SocialAccount{}, redactedError(ErrStorage, err)
	}
	return acc, nil
}

// LinkAccount claims (provider, issuer, providerUserID) for userID, or refreshes metadata/tokens
// if that exact identity is already linked to userID.
func (s *Socialite) LinkAccount(ctx context.Context, userID string, profile *Profile) (SocialAccount, error) {
	uid, err := validateUserID(userID)
	if err != nil {
		return SocialAccount{}, err
	}
	validated, err := s.validateProfile(ctx, profile)
	if err != nil {
		return SocialAccount{}, err
	}

	lockCtx, unlock, err := s.lockIdentity(ctx, validated.provider, validated.issuer, validated.providerUserID)
	if err != nil {
		return SocialAccount{}, err
	}
	defer unlock()

	existing, err := s.FindLinkWithIssuer(lockCtx, validated.provider, validated.issuer, validated.providerUserID)
	if err != nil {
		return SocialAccount{}, err
	}
	if existing != nil {
		if existing.UserID != uid {
			return SocialAccount{}, ErrAlreadyLinkedToAnotherUser
		}
		return s.refreshExistingValidated(lockCtx, existing.ID, uid, validated)
	}

	s.mu.RLock()
	store := s.store
	s.mu.RUnlock()
	hasProvider, err := store.UserHasProvider(lockCtx, uid, validated.provider, validated.issuer)
	if err != nil {
		return SocialAccount{}, redactedError(ErrStorage, err)
	}
	if hasProvider {
		return SocialAccount{}, ErrProviderAlreadyLinked
	}

	return s.insertValidated(lockCtx, uid, validated)
}

// ResolveLogin resolves an OAuth profile into an existing linked user, a verified-email link,
// or a newly created user following all fail-closed security invariants from laravel-rust-socialite.
func (s *Socialite) ResolveLogin(
	ctx context.Context,
	profile *Profile,
	findUserByEmail func(ctx context.Context, email string) (*ExistingEmailUser, error),
	createUser func(ctx context.Context, reg RegistrationProfile) (string, error),
) (*Resolution, error) {
	validated, err := s.validateProfile(ctx, profile)
	if err != nil {
		return nil, err
	}

	lockCtx, unlock, err := s.lockIdentity(ctx, validated.provider, validated.issuer, validated.providerUserID)
	if err != nil {
		return nil, err
	}
	defer unlock()

	s.mu.RLock()
	cfg := s.cfg
	store := s.store
	s.mu.RUnlock()

	txRunner := cfg.RunInTransaction
	if txRunner == nil {
		if txStore, ok := store.(TransactionalAccountStore); ok {
			txRunner = txStore.WithTransaction
		}
	}

	if txRunner == nil {
		res, _, err := s.resolveLoginLocked(lockCtx, validated, cfg, store, findUserByEmail, createUser)
		return res, err
	}

	var res *Resolution
	var createdConflict bool
	err = txRunner(lockCtx, func(txCtx context.Context) error {
		var stepErr error
		res, createdConflict, stepErr = s.resolveLoginLocked(txCtx, validated, cfg, store, findUserByEmail, createUser)
		return stepErr
	})
	if err != nil {
		// If a concurrent instance won a first-login registration race for the same provider identity,
		// our transaction rolled back the duplicate user; converge cleanly to the winning link.
		if createdConflict && errors.Is(err, ErrAlreadyLinkedToAnotherUser) {
			var refreshed *Resolution
			retryErr := txRunner(lockCtx, func(txCtx context.Context) error {
				existing, findErr := s.FindLinkWithIssuer(txCtx, validated.provider, validated.issuer, validated.providerUserID)
				if findErr != nil {
					return findErr
				}
				if existing == nil {
					return err
				}
				acc, refErr := s.refreshExistingValidated(txCtx, existing.ID, existing.UserID, validated)
				if refErr != nil {
					return refErr
				}
				refreshed = &Resolution{
					Kind:    ResolutionExistingLink,
					UserID:  acc.UserID,
					Account: acc,
				}
				return nil
			})
			if retryErr == nil && refreshed != nil {
				return refreshed, nil
			}
		}
		return nil, err
	}
	return res, nil
}

func (s *Socialite) resolveLoginLocked(
	ctx context.Context,
	validated *validatedProfile,
	cfg Config,
	store AccountStore,
	findUserByEmail func(ctx context.Context, email string) (*ExistingEmailUser, error),
	createUser func(ctx context.Context, reg RegistrationProfile) (string, error),
) (*Resolution, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}

	// 1. Existing link wins immediately via update-only refresh.
	existing, err := s.FindLinkWithIssuer(ctx, validated.provider, validated.issuer, validated.providerUserID)
	if err != nil {
		return nil, false, err
	}
	if existing != nil {
		refreshed, err := s.refreshExistingValidated(ctx, existing.ID, existing.UserID, validated)
		if err != nil {
			return nil, false, err
		}
		return &Resolution{
			Kind:    ResolutionExistingLink,
			UserID:  refreshed.UserID,
			Account: refreshed,
		}, false, nil
	}

	// 2 & 3. Check for existing local account matching normalized email.
	if validated.email != "" && findUserByEmail != nil {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		existingUser, err := findUserByEmail(ctx, validated.email)
		if err != nil {
			return nil, false, redactedError(ErrCallback, err)
		}
		if existingUser != nil {
			existingUserID, err := validateUserID(existingUser.UserID)
			if err != nil {
				return nil, false, err
			}
			providerKey := validated.providerKey()
			alreadyHasProvider, err := store.UserHasProvider(ctx, existingUserID, validated.provider, validated.issuer)
			if err != nil {
				return nil, false, redactedError(ErrStorage, err)
			}

			// ALL FOUR invariants must hold before verified-email auto-linking!
			if validated.emailVerified &&
				cfg.IsTrustedForEmailLinking(providerKey) &&
				existingUser.EmailVerified &&
				!alreadyHasProvider {
				account, err := s.insertValidated(ctx, existingUserID, validated)
				if err != nil {
					if errors.Is(err, ErrProviderAlreadyLinked) {
						return nil, false, ErrEmailRequiresManualLink
					}
					return nil, false, err
				}
				return &Resolution{
					Kind:    ResolutionLinkedByVerifiedEmail,
					UserID:  account.UserID,
					Account: account,
				}, false, nil
			}
			return nil, false, ErrEmailRequiresManualLink
		}
	}

	// 4. Enforce registration toggle.
	if !cfg.AllowRegistration {
		return nil, false, ErrRegistrationDisabled
	}
	if createUser == nil {
		return nil, false, redactedError(ErrCallback, errors.New("createUser callback is nil"))
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}

	// 5. Create user from token-free RegistrationProfile and claim link.
	rawUserID, err := createUser(ctx, validated.toRegistrationProfile())
	if err != nil {
		return nil, false, redactedError(ErrCallback, err)
	}
	newUserID, err := validateUserID(rawUserID)
	if err != nil {
		return nil, false, err
	}
	account, err := s.insertValidated(ctx, newUserID, validated)
	if err != nil {
		return nil, errors.Is(err, ErrAlreadyLinkedToAnotherUser), err
	}
	return &Resolution{
		Kind:    ResolutionCreated,
		UserID:  account.UserID,
		Account: account,
	}, false, nil
}

// Unlink removes a user's linked social account for provider (enforcing last-auth-method guard).
func (s *Socialite) Unlink(ctx context.Context, userID, provider string, hasOtherAuthMethod bool) error {
	uid, err := validateUserID(userID)
	if err != nil {
		return err
	}
	norm, err := normalizeProvider(provider)
	if err != nil {
		return err
	}
	issuer, err := s.resolveIssuer(norm, "")
	if err != nil {
		return err
	}
	s.mu.RLock()
	store := s.store
	s.mu.RUnlock()
	err = store.Unlink(ctx, uid, norm, issuer, hasOtherAuthMethod)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrCannotUnlinkLastAuthMethod) {
			return err
		}
		return redactedError(ErrStorage, err)
	}
	return nil
}

// UnlinkByID removes a specific social link owned by userID (enforcing last-auth-method guard).
func (s *Socialite) UnlinkByID(ctx context.Context, userID string, accountID int64, hasOtherAuthMethod bool) error {
	uid, err := validateUserID(userID)
	if err != nil {
		return err
	}
	s.mu.RLock()
	store := s.store
	s.mu.RUnlock()
	err = store.UnlinkByID(ctx, uid, accountID, hasOtherAuthMethod)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrCannotUnlinkLastAuthMethod) {
			return err
		}
		return redactedError(ErrStorage, err)
	}
	return nil
}

// UnlinkAllForUser removes every social link for userID (invoke on local user deletion).
func (s *Socialite) UnlinkAllForUser(ctx context.Context, userID string) (int64, error) {
	uid, err := validateUserID(userID)
	if err != nil {
		return 0, err
	}
	s.mu.RLock()
	store := s.store
	s.mu.RUnlock()
	n, err := store.UnlinkAllForUser(ctx, uid)
	if err != nil {
		return 0, redactedError(ErrStorage, err)
	}
	return n, nil
}

// PurgeAllStoredTokens scrubs all persisted encrypted tokens without removing sign-in links.
func (s *Socialite) PurgeAllStoredTokens(ctx context.Context) (int64, error) {
	s.mu.RLock()
	store := s.store
	nowFn := s.nowFn
	s.mu.RUnlock()
	now := nowFn()
	n, err := store.PurgeAllStoredTokens(ctx, now)
	if err != nil {
		return 0, redactedError(ErrStorage, err)
	}
	return n, nil
}

func (s *Socialite) insertValidated(ctx context.Context, userID string, v *validatedProfile) (SocialAccount, error) {
	s.mu.RLock()
	store := s.store
	nowFn := s.nowFn
	s.mu.RUnlock()
	now := nowFn()

	acc, err := store.Insert(ctx, SocialAccount{
		UserID:                userID,
		Provider:              v.provider,
		Issuer:                v.issuer,
		ProviderUserID:        v.providerUserID,
		Email:                 v.email,
		Nickname:              v.nickname,
		AvatarURL:             v.avatarURL,
		AccessTokenEncrypted:  v.accessTokenEncrypted,
		RefreshTokenEncrypted: v.refreshTokenEncrypted,
		ExpiresAt:             v.expiresAt,
		CreatedAt:             now,
		UpdatedAt:             now,
	})
	if err != nil {
		if errors.Is(err, ErrAlreadyLinkedToAnotherUser) || errors.Is(err, ErrProviderAlreadyLinked) {
			return SocialAccount{}, err
		}
		return SocialAccount{}, redactedError(ErrStorage, err)
	}
	return acc, nil
}

func (s *Socialite) lookupConfiguredProvider(provider string) (ProviderSpec, ProviderCredentials, error) {
	norm, err := normalizeProvider(provider)
	if err != nil {
		return ProviderSpec{}, ProviderCredentials{}, err
	}
	s.mu.RLock()
	spec, ok := s.specs[norm]
	creds := s.cfg.Providers[norm]
	s.mu.RUnlock()
	if !ok {
		return ProviderSpec{}, ProviderCredentials{}, wrapError(ErrProviderNotFound, norm, nil)
	}
	if strings.TrimSpace(creds.ClientID) == "" {
		return ProviderSpec{}, ProviderCredentials{}, wrapError(ErrProviderNotConfigured, norm, nil)
	}
	return spec, creds, nil
}

func (s *Socialite) resolveRedirectURI(provider, configured, override string) string {
	raw := firstNonEmpty(override, configured)
	s.mu.RLock()
	appURL := strings.TrimRight(strings.TrimSpace(s.cfg.AppURL), "/")
	s.mu.RUnlock()
	if raw == "" {
		if appURL != "" {
			return fmt.Sprintf("%s/auth/%s/callback", appURL, provider)
		}
		return ""
	}
	if strings.HasPrefix(raw, "/") && appURL != "" {
		return appURL + raw
	}
	return raw
}

func (s *Socialite) isSecureCookie(r *web.Request, cfg Config) bool {
	if cfg.CookieSecure != nil {
		return *cfg.CookieSecure
	}
	if r != nil && r.IsSecure() {
		return true
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.AppURL)), "https://")
}

func mergeScopes(groups ...[]string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, g := range groups {
		for _, sc := range g {
			sc = strings.TrimSpace(sc)
			if sc == "" {
				continue
			}
			if _, ok := seen[sc]; !ok {
				seen[sc] = struct{}{}
				out = append(out, sc)
			}
		}
	}
	return out
}
