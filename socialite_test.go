package socialite_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/kitze/laravel-go-socialite"
)

func newTestApp(t testing.TB, envVars map[string]string, opts laravel.Options) *laravel.App {
	t.Helper()
	vars := map[string]string{
		"APP_ENV":              "testing",
		"APP_DEBUG":            "true",
		"APP_KEY":              crypt.GenerateKey(crypt.AES256CBC),
		"APP_URL":              "http://localhost",
		"CACHE_STORE":          "memory",
		"SESSION_DRIVER":       "memory",
		"QUEUE_CONNECTION":     "sync",
		"OTEL_SDK_DISABLED":    "true",
		"BROADCAST_CONNECTION": "discard",
		"FEATURE_STORE":        "memory",
		"MAIL_MAILER":          "log",
	}
	for k, v := range envVars {
		vars[k] = v
	}
	env := config.NewEnv(vars)
	opts.Env = env
	opts.Config = config.FromEnv(env)
	app, err := laravel.New(opts)
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return app
}

func TestPKCEAndStateCookieRoundTripAndTamperRejection(t *testing.T) {
	t.Parallel()

	pkce, err := socialite.GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE: %v", err)
	}
	if pkce.Method != "S256" || !socialite.VerifyPKCE(pkce.Verifier, pkce.Challenge) {
		t.Fatalf("PKCE S256 verification failed: %+v", pkce)
	}
	if socialite.VerifyPKCE("wrong-verifier", pkce.Challenge) {
		t.Fatal("expected VerifyPKCE to fail on mismatched verifier")
	}

	now := time.Unix(1_750_000_000, 0)
	payload := socialite.OAuthStatePayload{
		State:        "state-abc",
		CodeVerifier: pkce.Verifier,
		Provider:     socialite.ProviderGitHub,
		RedirectURI:  "https://app.test/auth/github/callback",
		IssuedAt:     now.Unix(),
	}
	signed, err := socialite.EncodeStateCookie(payload, "super-secret-signing-key")
	if err != nil {
		t.Fatalf("EncodeStateCookie: %v", err)
	}

	decoded, ok := socialite.DecodeStateCookie(signed, "super-secret-signing-key", now.Add(5*time.Minute), 10*time.Minute)
	if !ok || decoded.State != "state-abc" || decoded.CodeVerifier != pkce.Verifier {
		t.Fatalf("DecodeStateCookie failed: ok=%v decoded=%+v", ok, decoded)
	}
	if _, ok := socialite.DecodeStateCookie(signed, "wrong-secret", now, 10*time.Minute); ok {
		t.Fatal("expected DecodeStateCookie to reject wrong secret")
	}
	if _, ok := socialite.DecodeStateCookie(signed+"x", "super-secret-signing-key", now, 10*time.Minute); ok {
		t.Fatal("expected DecodeStateCookie to reject tampered signature")
	}
	if _, ok := socialite.DecodeStateCookie(signed, "super-secret-signing-key", now.Add(11*time.Minute), 10*time.Minute); ok {
		t.Fatal("expected DecodeStateCookie to reject expired cookie")
	}
}

func TestConfigValidationAndGitLabURLPolicy(t *testing.T) {
	t.Parallel()

	if _, err := socialite.ValidateBaseURL("https://git.acme.test///"); err != nil {
		t.Fatalf("expected valid https URL, got %v", err)
	}
	for _, bad := range []string{
		"",
		"http://git.acme.test",
		"http://127.0.0.1:8080",
		"not-a-url",
		"ftp://gitlab.com",
		"https://user:pass@gitlab.com",
		"https://gitlab.com?foo=bar",
		"https://gitlab.com#frag",
	} {
		if _, err := socialite.ValidateBaseURL(bad); err == nil {
			t.Errorf("expected ValidateBaseURL(%q) to fail", bad)
		}
	}

	if _, err := socialite.ValidateBaseURLWithPolicy("http://git.acme.test", true); err == nil {
		t.Fatal("non-loopback http must stay rejected")
	}
	for _, okURL := range []string{"http://127.0.0.1:8080", "http://localhost:3000", "http://[::1]:3000"} {
		if _, err := socialite.ValidateBaseURLWithPolicy(okURL, true); err != nil {
			t.Errorf("expected loopback URL %q to succeed: %v", okURL, err)
		}
	}

	cfg := socialite.DefaultConfig()
	if len(cfg.TrustedEmailLinkingProviderList()) != 0 {
		t.Fatal("default trust list must be empty")
	}
	cfg.TrustedEmailLinkingProviders = "none,google"
	if err := cfg.Validate(); err == nil {
		t.Fatal("mixing disable sentinel with provider must fail validation")
	}
	if cfg.IsTrustedForEmailLinking("google") {
		t.Fatal("mixed sentinel must fail closed")
	}

	// Startup check inside laravel.New rejects invalid SOCIALITE_GITLAB_URL.
	env := config.NewEnv(map[string]string{
		"APP_ENV":              "testing",
		"APP_KEY":              crypt.GenerateKey(crypt.AES256CBC),
		"SOCIALITE_GITLAB_URL": "http://insecure.example.com",
	})
	_, err := laravel.New(laravel.Options{
		Config:   config.FromEnv(env),
		Env:      env,
		Packages: []laravel.Package{socialite.New()},
	})
	if err == nil {
		t.Fatal("expected laravel.New to fail on invalid SOCIALITE_GITLAB_URL")
	}
}

func TestProviderParsersHardening(t *testing.T) {
	t.Parallel()

	email, verified := socialite.ResolveGitHubEmail([]map[string]any{
		{"email": "unverified@example.com", "primary": true, "verified": false},
		{"email": "secondary@example.com", "primary": false, "verified": true},
	})
	if email != "secondary@example.com" || !verified {
		t.Fatalf("got (%q, %v), want (secondary@example.com, true)", email, verified)
	}
	email, verified = socialite.ResolveGitHubEmail([]map[string]any{
		{"email": "secondary@example.com", "primary": false, "verified": true},
		{"email": "primary@example.com", "primary": true, "verified": true},
	})
	if email != "primary@example.com" || !verified {
		t.Fatalf("got (%q, %v), want (primary@example.com, true)", email, verified)
	}
	email, verified = socialite.ResolveGitHubEmail([]map[string]any{
		{"email": "only@example.com", "primary": true, "verified": false},
	})
	if email != "only@example.com" || verified {
		t.Fatalf("got (%q, %v), want (only@example.com, false)", email, verified)
	}

	dc, err := socialite.ParseDiscordProfile(map[string]any{
		"id": "12345", "username": "kitze", "global_name": "Kitze",
		"email": "k@example.com", "verified": true, "avatar": "a_9999",
	})
	if err != nil || dc.AvatarURL != "https://cdn.discordapp.com/avatars/12345/a_9999.gif" || !dc.EmailVerified {
		t.Fatalf("unexpected discord profile: %+v err=%v", dc, err)
	}
	dcBad, err := socialite.ParseDiscordProfile(map[string]any{
		"id": "12345", "username": "kitze", "avatar": "../evil",
	})
	if err != nil || dcBad.AvatarURL != "" {
		t.Fatalf("expected injected avatar to be dropped, got %+v err=%v", dcBad, err)
	}

	if _, err := socialite.ParseGitLabProfile(map[string]any{"id": 42.5}); err == nil {
		t.Fatal("expected float id to fail")
	}
	if _, err := socialite.ParseGitLabProfile(map[string]any{"id": -1.0}); err == nil {
		t.Fatal("expected negative id to fail")
	}
	gl, err := socialite.ParseGitLabProfile(map[string]any{
		"id": json.Number("42"), "username": "ada", "email": "ada@example.com", "confirmed_at": "2025-01-01T00:00:00Z",
	})
	if err != nil || gl.ProviderUserID != "42" || !gl.EmailVerified {
		t.Fatalf("unexpected gitlab profile: %+v err=%v", gl, err)
	}

	if _, err := socialite.ParseLinearProfile(map[string]any{"errors": []any{map[string]any{"message": "Unauthorized"}}}); err == nil {
		t.Fatal("expected GraphQL errors to fail")
	}
	lin, err := socialite.ParseLinearProfile(map[string]any{
		"data": map[string]any{"viewer": map[string]any{"id": "lin_1", "displayName": "linuser", "email": "lin@example.com"}},
	})
	if err != nil || lin.EmailVerified || lin.Email != "lin@example.com" {
		t.Fatalf("unexpected linear profile: %+v err=%v", lin, err)
	}

	xp, err := socialite.ParseXProfile(map[string]any{
		"data": map[string]any{"id": "987", "name": "Kitze", "username": "thekitze"},
	})
	if err != nil || xp.Email != "" || xp.Nickname != "thekitze" {
		t.Fatalf("unexpected X profile: %+v err=%v", xp, err)
	}

	prof := socialite.Profile{Provider: "github", ProviderUserID: "1", AccessToken: "gho_secret", RefreshToken: "ghr_secret"}
	if strings.Contains(prof.String(), "gho_secret") || strings.Contains(prof.String(), "ghr_secret") {
		t.Fatalf("Profile.String leaked tokens: %s", prof.String())
	}
}

func TestLaravelEndToEndGitHubAndGooglePKCEOAuthFlow(t *testing.T) {
	t.Parallel()

	var capturedChallenge atomic.Value

	oauthServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ch, _ := capturedChallenge.Load().(string)
		switch r.URL.Path {
		case "/github/token":
			_ = r.ParseForm()
			if !socialite.VerifyPKCE(r.FormValue("code_verifier"), ch) {
				http.Error(w, "invalid pkce verifier", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "gho_live_token",
				"refresh_token": "ghr_live_refresh",
				"token_type":    "bearer",
				"expires_in":    3600,
			})
		case "/github/user":
			if r.Header.Get("Authorization") != "Bearer gho_live_token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":         101,
				"login":      "octokitze",
				"name":       "Octo Kitze",
				"email":      nil,
				"avatar_url": "https://avatars.githubusercontent.com/u/101",
			})
		case "/github/user/emails":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"email": "unverified@example.com", "primary": false, "verified": false},
				{"email": "kitze@example.com", "primary": true, "verified": true},
			})
		case "/google/token":
			_ = r.ParseForm()
			if !socialite.VerifyPKCE(r.FormValue("code_verifier"), ch) {
				http.Error(w, "invalid pkce verifier", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "ya29_google_token",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		case "/google/userinfo":
			if r.Header.Get("Authorization") != "Bearer ya29_google_token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":            "google-sub-77",
				"name":           "Ada Lovelace",
				"email":          "ada@example.com",
				"email_verified": true,
				"picture":        "https://lh3.googleusercontent.com/ada.png",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer oauthServer.Close()

	pkg := socialite.New(func(cfg *socialite.Config) {
		cfg.HTTPClient = oauthServer.Client()
		cfg.TrustedEmailLinkingProviders = "github,google"
		cfg.StoreTokens = true
		cfg.Providers[socialite.ProviderGitHub] = socialite.ProviderCredentials{
			ClientID:     "gh_client",
			ClientSecret: "gh_secret",
			AuthorizeURL: oauthServer.URL + "/github/authorize",
			TokenURL:     oauthServer.URL + "/github/token",
			UserURL:      oauthServer.URL + "/github/user",
			EmailsURL:    oauthServer.URL + "/github/user/emails",
		}
		cfg.Providers[socialite.ProviderGoogle] = socialite.ProviderCredentials{
			ClientID:     "google_client",
			ClientSecret: "google_secret",
			AuthorizeURL: oauthServer.URL + "/google/authorize",
			TokenURL:     oauthServer.URL + "/google/token",
			UserURL:      oauthServer.URL + "/google/userinfo",
		}
	})

	app := newTestApp(t, nil, laravel.Options{
		Packages: []laravel.Package{pkg},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/auth/{provider}/redirect", func(r *web.Request) *web.Response {
					return socialite.From(r).Redirect(r, r.PathValue("provider"))
				})
				route.Get("/auth/{provider}/callback", func(r *web.Request) *web.Response {
					svc := socialite.From(r)
					prof, err := svc.Callback(r, r.PathValue("provider"))
					if err != nil {
						return web.Fail(err).WithCookie(svc.ClearStateCookie())
					}
					res, err := svc.ResolveLogin(r, prof,
						func(context.Context, string) (*socialite.ExistingEmailUser, error) { return nil, nil },
						func(_ context.Context, reg socialite.RegistrationProfile) (string, error) {
							return "usr_" + reg.Provider + "_" + reg.ProviderUserID, nil
						},
					)
					if err != nil {
						return web.Fail(err).WithCookie(svc.ClearStateCookie())
					}
					return web.JSON(map[string]any{
						"kind":           res.Kind,
						"userId":         res.UserID,
						"provider":       res.Account.Provider,
						"providerUserId": res.Account.ProviderUserID,
						"email":          res.Account.Email,
						"emailVerified":  prof.EmailVerified,
					}).WithCookie(svc.ClearStateCookie())
				})
			},
		},
	})

	srv := httptest.NewServer(app)
	defer srv.Close()

	jar, _ := cookiejar.New(nil)
	httpClient := &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	getJSON := func(path string) (*http.Response, map[string]any) {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.Header.Set("Accept", "application/json")
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		return resp, body
	}

	// 1. GitHub PKCE redirect.
	resp, err := httpClient.Get(srv.URL + "/auth/github/redirect")
	if err != nil {
		t.Fatalf("redirect: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status=%d, want 302", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		t.Fatalf("parse location: %v", err)
	}
	q := loc.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("state") == "" {
		t.Fatalf("missing PKCE/state params: %s", loc.String())
	}
	capturedChallenge.Store(q.Get("code_challenge"))
	state := q.Get("state")

	// Cross-provider state replay MUST fail with 403!
	badResp, _ := getJSON("/auth/google/callback?code=abc&state=" + url.QueryEscape(state))
	if badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-provider state replay status=%d, want 403", badResp.StatusCode)
	}

	// Re-start GitHub redirect and complete valid callback.
	resp2, err := httpClient.Get(srv.URL + "/auth/github/redirect")
	if err != nil {
		t.Fatalf("redirect 2: %v", err)
	}
	resp2.Body.Close()
	loc2, _ := url.Parse(resp2.Header.Get("Location"))
	capturedChallenge.Store(loc2.Query().Get("code_challenge"))
	state2 := loc2.Query().Get("state")

	cbResp, cbBody := getJSON("/auth/github/callback?code=gh_code_123&state=" + url.QueryEscape(state2))
	if cbResp.StatusCode != http.StatusOK {
		t.Fatalf("github callback status=%d body=%v", cbResp.StatusCode, cbBody)
	}
	if cbBody["userId"] != "usr_github_101" || cbBody["email"] != "kitze@example.com" || cbBody["emailVerified"] != true {
		t.Fatalf("unexpected github callback payload: %v", cbBody)
	}

	// Replaying the same callback fails with 403 because state cookie was cleared.
	replayResp, _ := getJSON("/auth/github/callback?code=gh_code_123&state=" + url.QueryEscape(state2))
	if replayResp.StatusCode != http.StatusForbidden {
		t.Fatalf("replay status=%d, want 403", replayResp.StatusCode)
	}

	// Verify encrypted tokens were persisted via Laravel crypt and can be decrypted.
	appCtx := app.Context(context.Background())
	svc := socialite.From(appCtx)
	link, err := svc.FindLink(appCtx, socialite.ProviderGitHub, "101")
	if err != nil || link == nil {
		t.Fatalf("FindLink failed: link=%v err=%v", link, err)
	}
	if link.AccessTokenEncrypted == nil || link.AccessTokenEncrypted.Ciphertext() == "gho_live_token" {
		t.Fatalf("expected encrypted ciphertext, got %v", link.AccessTokenEncrypted)
	}
	if strings.Contains(link.String(), link.AccessTokenEncrypted.Ciphertext()) {
		t.Fatal("SocialAccount.String must redact ciphertext")
	}
	plainAccess, err := svc.DecryptAccessToken(appCtx, link)
	if err != nil || plainAccess != "gho_live_token" {
		t.Fatalf("DecryptAccessToken got (%q, %v)", plainAccess, err)
	}

	// 2. Google PKCE redirect -> callback.
	respG, err := httpClient.Get(srv.URL + "/auth/google/redirect")
	if err != nil {
		t.Fatalf("google redirect: %v", err)
	}
	respG.Body.Close()
	locG, _ := url.Parse(respG.Header.Get("Location"))
	capturedChallenge.Store(locG.Query().Get("code_challenge"))
	stateG := locG.Query().Get("state")

	cbG, bodyG := getJSON("/auth/google/callback?code=g_code_456&state=" + url.QueryEscape(stateG))
	if cbG.StatusCode != http.StatusOK || bodyG["userId"] != "usr_google_google-sub-77" || bodyG["email"] != "ada@example.com" {
		t.Fatalf("unexpected google callback: status=%d body=%v", cbG.StatusCode, bodyG)
	}

	// OAuth error parameter -> 403.
	errResp, _ := getJSON("/auth/google/callback?error=access_denied")
	if errResp.StatusCode != http.StatusForbidden {
		t.Fatalf("error=access_denied status=%d, want 403", errResp.StatusCode)
	}
}

func TestAccountLinkingSecurityInvariants(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	closedSvc, err := socialite.NewService(socialite.DefaultConfig())
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	_, err = closedSvc.ResolveLogin(ctx,
		&socialite.Profile{Provider: "google", ProviderUserID: "g-1", Email: "alice@example.com", EmailVerified: true},
		func(context.Context, string) (*socialite.ExistingEmailUser, error) {
			return &socialite.ExistingEmailUser{UserID: "user_alice", EmailVerified: true}, nil
		},
		func(context.Context, socialite.RegistrationProfile) (string, error) {
			t.Fatal("must not create user on email collision")
			return "", nil
		},
	)
	if !errors.Is(err, socialite.ErrEmailRequiresManualLink) {
		t.Fatalf("expected ErrEmailRequiresManualLink, got %v", err)
	}

	cfg := socialite.DefaultConfig()
	cfg.TrustedEmailLinkingProviders = "google,github"
	svc, err := socialite.NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// 1. Pre-hijack against unverified local user is blocked.
	_, err = svc.ResolveLogin(ctx,
		&socialite.Profile{Provider: "google", ProviderUserID: "g-victim", Email: "victim@corp.com", EmailVerified: true},
		func(context.Context, string) (*socialite.ExistingEmailUser, error) {
			return &socialite.ExistingEmailUser{UserID: "user_attacker", EmailVerified: false}, nil
		},
		nil,
	)
	if !errors.Is(err, socialite.ErrEmailRequiresManualLink) {
		t.Fatalf("pre-hijack must be blocked, got %v", err)
	}

	// 2. Trusted provider + verified remote + verified local + no existing link -> links cleanly.
	res, err := svc.ResolveLogin(ctx,
		&socialite.Profile{
			Provider: "google", ProviderUserID: "g-alice-1",
			Email: "  Alice@Example.com ", EmailVerified: true,
			AvatarURL: "javascript:alert(1)",
		},
		func(_ context.Context, email string) (*socialite.ExistingEmailUser, error) {
			if email != "alice@example.com" {
				t.Fatalf("email not normalized: %q", email)
			}
			return &socialite.ExistingEmailUser{UserID: "user_alice", EmailVerified: true}, nil
		},
		nil,
	)
	if err != nil || res.Kind != socialite.ResolutionLinkedByVerifiedEmail || res.Account.AvatarURL != "" {
		t.Fatalf("unexpected resolution: %+v err=%v", res, err)
	}

	// 3. Recycled email takeover blocked.
	_, err = svc.ResolveLogin(ctx,
		&socialite.Profile{Provider: "google", ProviderUserID: "g-alice-recycled", Email: "alice@example.com", EmailVerified: true},
		func(context.Context, string) (*socialite.ExistingEmailUser, error) {
			return &socialite.ExistingEmailUser{UserID: "user_alice", EmailVerified: true}, nil
		},
		nil,
	)
	if !errors.Is(err, socialite.ErrEmailRequiresManualLink) {
		t.Fatalf("recycled subject must be blocked, got %v", err)
	}

	// 4. Validation runs before createUser callback side effects.
	var createdCalled atomic.Bool
	_, err = svc.ResolveLogin(ctx,
		&socialite.Profile{Provider: "x", ProviderUserID: "x-bad", Email: strings.Repeat("a", 300) + "@example.com", EmailVerified: true},
		func(context.Context, string) (*socialite.ExistingEmailUser, error) { return nil, nil },
		func(context.Context, socialite.RegistrationProfile) (string, error) {
			createdCalled.Store(true)
			return "orphan", nil
		},
	)
	if !errors.Is(err, socialite.ErrInvalidInput) || createdCalled.Load() {
		t.Fatalf("validation must run before createUser: err=%v called=%v", err, createdCalled.Load())
	}

	// 5. Last-auth-method unlink guard + update-only refresh never resurrects unlinked row.
	if err := svc.Unlink(ctx, "user_alice", "google", false); !errors.Is(err, socialite.ErrCannotUnlinkLastAuthMethod) {
		t.Fatalf("expected ErrCannotUnlinkLastAuthMethod, got %v", err)
	}
	if err := svc.Unlink(ctx, "user_alice", "google", true); err != nil {
		t.Fatalf("unlink with other auth method failed: %v", err)
	}
	if _, err := svc.RefreshExistingLink(ctx, res.Account.ID, "user_alice", &socialite.Profile{Provider: "google", ProviderUserID: "g-alice-1"}); !errors.Is(err, socialite.ErrNotFound) {
		t.Fatalf("refresh after unlink must fail with ErrNotFound, got %v", err)
	}

	// 6. GitLab issuer binding prevents cross-instance aliasing.
	sharedStore := socialite.NewMemoryAccountStore()
	cfgCom := socialite.DefaultConfig()
	cfgCom.Store = sharedStore
	cfgCom.GitLabURL = "https://gitlab.com"
	cfgCom.TrustedEmailLinkingProviders = "gitlab"
	svcCom, _ := socialite.NewService(cfgCom)

	cfgAcme := socialite.DefaultConfig()
	cfgAcme.Store = sharedStore
	cfgAcme.GitLabURL = "https://git.acme.test"
	cfgAcme.TrustedEmailLinkingProviders = "gitlab"
	svcAcme, _ := socialite.NewService(cfgAcme)

	if _, err := svcCom.LinkAccount(ctx, "user_com_42", &socialite.Profile{Provider: "gitlab", ProviderUserID: "42", Email: "dev@acme.test", EmailVerified: true}); err != nil {
		t.Fatalf("link gitlab.com: %v", err)
	}
	if found, err := svcAcme.FindLink(ctx, "gitlab", "42"); err != nil || found != nil {
		t.Fatalf("self-hosted gitlab must not alias gitlab.com subject 42: found=%v err=%v", found, err)
	}
	_, err = svcAcme.ResolveLogin(ctx,
		&socialite.Profile{Provider: "gitlab", ProviderUserID: "42", Email: "dev@acme.test", EmailVerified: true},
		func(context.Context, string) (*socialite.ExistingEmailUser, error) {
			return &socialite.ExistingEmailUser{UserID: "user_com_42", EmailVerified: true}, nil
		},
		nil,
	)
	if !errors.Is(err, socialite.ErrEmailRequiresManualLink) {
		t.Fatalf("gitlab.com trust must not apply to self-hosted gitlab: err=%v", err)
	}
}

func TestSocialiteHardeningFixes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. GoString (%#v) redacts secrets on Token, Profile, ProviderCredentials, and SocialAccount.
	tok := socialite.Token{AccessToken: "secret_acc_1", RefreshToken: "secret_ref_1", IDToken: "secret_id_1"}
	prof := socialite.Profile{Provider: "github", ProviderUserID: "1", AccessToken: "secret_acc_2", RefreshToken: "secret_ref_2"}
	creds := socialite.ProviderCredentials{ClientID: "cid", ClientSecret: "super_client_secret"}
	acct := socialite.SocialAccount{ID: 1, UserID: "u", Provider: "github", AccessTokenEncrypted: socialite.NewEncryptedToken("enc_ct_1")}
	dumped := fmt.Sprintf("%#v %#v %#v %#v", tok, prof, creds, acct)
	for _, secret := range []string{"secret_acc_1", "secret_ref_1", "secret_id_1", "secret_acc_2", "secret_ref_2", "super_client_secret", "enc_ct_1"} {
		if strings.Contains(dumped, secret) {
			t.Fatalf("GoString (%%#v) leaked %q: %s", secret, dumped)
		}
	}

	// 2. Standalone StoreTokens=true with custom Store and no StateSecret/TokenCipher must fail closed.
	badCfg := socialite.DefaultConfig()
	badCfg.Store = socialite.NewMemoryAccountStore()
	badCfg.StoreTokens = true
	if _, err := socialite.NewService(badCfg); !errors.Is(err, socialite.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for standalone StoreTokens without secret/cipher, got %v", err)
	}

	// 3. Config() clones mutable maps so concurrent RegisterProvider writes never race.
	svc, err := socialite.NewService(socialite.DefaultConfig())
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 50 {
			_ = svc.RegisterProvider("custom", socialite.ProviderSpec{
				Issuer: "https://id.example.test",
				FetchUser: func(context.Context, *http.Client, string) (*socialite.Profile, error) {
					return nil, nil
				},
			}, &socialite.ProviderCredentials{ClientID: fmt.Sprintf("cid-%d", i)})
		}
	}()
	go func() {
		defer wg.Done()
		for range 50 {
			snap := svc.Config()
			for k := range snap.Providers {
				_ = k
			}
		}
	}()
	wg.Wait()

	// 4. FetchProfile returning (nil, nil) returns ErrProvider instead of panicking.
	if _, err := svc.FetchProfile(ctx, "custom", "tok"); !errors.Is(err, socialite.ErrProvider) {
		t.Fatalf("FetchProfile(nil, nil) = %v, want ErrProvider", err)
	}

	// 5. Custom provider Spec.Issuer is resolved by FindLink and Unlink.
	if _, err := svc.LinkAccount(ctx, "u-okta", &socialite.Profile{
		Provider:       "custom",
		Issuer:         "https://id.example.test",
		ProviderUserID: "sub-99",
	}); err != nil {
		t.Fatalf("LinkAccount custom issuer: %v", err)
	}
	found, err := svc.FindLink(ctx, "custom", "sub-99")
	if err != nil || found == nil || found.Issuer != "https://id.example.test" {
		t.Fatalf("FindLink custom issuer = (%+v, %v)", found, err)
	}
	if err := svc.Unlink(ctx, "u-okta", "custom", true); err != nil {
		t.Fatalf("Unlink custom issuer failed: %v", err)
	}

	// 6. Concurrent first logins via ResolveLogin create exactly 1 user (no orphans).
	var created atomic.Int64
	var loginWG sync.WaitGroup
	for range 8 {
		loginWG.Add(1)
		go func() {
			defer loginWG.Done()
			_, err := svc.ResolveLogin(ctx,
				&socialite.Profile{Provider: "x", ProviderUserID: "x-race-1"},
				nil,
				func(_ context.Context, _ socialite.RegistrationProfile) (string, error) {
					time.Sleep(5 * time.Millisecond)
					n := created.Add(1)
					return fmt.Sprintf("u-race-%d", n), nil
				},
			)
			if err != nil {
				t.Errorf("concurrent ResolveLogin error: %v", err)
			}
		}()
	}
	loginWG.Wait()
	if got := created.Load(); got != 1 {
		t.Fatalf("concurrent first-login createUser calls = %d, want exact 1", got)
	}

	// 7. X public client (no secret) uses body client_id; confidential client form-URL-encodes Basic auth.
	var sawPublicBodyClientID, sawEncodedBasic atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/public/token":
			if r.Header.Get("Authorization") != "" {
				http.Error(w, "unexpected auth header", http.StatusBadRequest)
				return
			}
			_ = r.ParseForm()
			if r.FormValue("client_id") == "pub_x_id" {
				sawPublicBodyClientID.Store(true)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok_pub"})
		case "/conf/token":
			auth := r.Header.Get("Authorization")
			raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "Basic "))
			if err == nil && string(raw) == url.QueryEscape("tenant:app")+":"+url.QueryEscape("sec+1%2") {
				sawEncodedBasic.Store(true)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok_conf"})
		}
	}))
	defer ts.Close()

	xCfg := socialite.DefaultConfig()
	xCfg.HTTPClient = ts.Client()
	xCfg.Providers[socialite.ProviderX] = socialite.ProviderCredentials{
		ClientID: "pub_x_id",
		TokenURL: ts.URL + "/public/token",
	}
	xSvc, err := socialite.NewService(xCfg)
	if err != nil {
		t.Fatalf("NewService x public: %v", err)
	}
	if _, err := xSvc.ExchangeCode(ctx, socialite.ProviderX, "code1", "verifier1", "https://app.test/cb"); err != nil {
		t.Fatalf("X public client ExchangeCode failed: %v", err)
	}
	if !sawPublicBodyClientID.Load() {
		t.Fatal("X public client did not send client_id in form body without Basic auth")
	}

	xConfCfg := socialite.DefaultConfig()
	xConfCfg.HTTPClient = ts.Client()
	xConfCfg.Providers[socialite.ProviderX] = socialite.ProviderCredentials{
		ClientID:     "tenant:app",
		ClientSecret: "sec+1%2",
		TokenURL:     ts.URL + "/conf/token",
	}
	xConfSvc, err := socialite.NewService(xConfCfg)
	if err != nil {
		t.Fatalf("NewService x conf: %v", err)
	}
	if _, err := xConfSvc.ExchangeCode(ctx, socialite.ProviderX, "code2", "verifier2", "https://app.test/cb"); err != nil {
		t.Fatalf("X confidential client ExchangeCode failed: %v", err)
	}
	if !sawEncodedBasic.Load() {
		t.Fatal("X confidential client did not RFC 6749 form-URL-encode Basic auth credentials")
	}

	// 8. Callback sanitizes malicious error query parameter (no newline/control reflection).
	req := httptest.NewRequest(http.MethodGet, "https://app.test/auth/github/callback?error=bad%0d%0ainjected+line", nil)
	_, err = xSvc.Callback(web.NewRequest(req), socialite.ProviderGitHub)
	if !errors.Is(err, socialite.ErrAccessDenied) {
		t.Fatalf("expected ErrAccessDenied, got %v", err)
	}
	if strings.Contains(err.Error(), "\n") || strings.Contains(err.Error(), "\r") || strings.Contains(err.Error(), "injected") {
		t.Fatalf("Callback reflected unsanitized error param: %q", err.Error())
	}
}
