package socialite_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kitze/laravel-go-socialite"
)

// transactionalTestStore simulates a relational DB storing both local users and social accounts
// with transactional commit/rollback and unique constraints across multiple Socialite instances.
type transactionalTestStore struct {
	mu           sync.Mutex
	users        map[string]socialite.RegistrationProfile
	accounts     map[int64]socialite.SocialAccount
	nextID       int64
	failOnInsert error
}

type testTxKey struct{}

type testTxState struct {
	pendingUsers    map[string]socialite.RegistrationProfile
	pendingAccounts map[int64]socialite.SocialAccount
	deletedAccounts map[int64]bool
}

func newTransactionalTestStore() *transactionalTestStore {
	return &transactionalTestStore{
		users:    make(map[string]socialite.RegistrationProfile),
		accounts: make(map[int64]socialite.SocialAccount),
		nextID:   1,
	}
}

func (s *transactionalTestStore) WithTransaction(ctx context.Context, fn func(ctx context.Context) error) error {
	tx := &testTxState{
		pendingUsers:    make(map[string]socialite.RegistrationProfile),
		pendingAccounts: make(map[int64]socialite.SocialAccount),
		deletedAccounts: make(map[int64]bool),
	}
	txCtx := context.WithValue(ctx, testTxKey{}, tx)
	if err := fn(txCtx); err != nil {
		// Roll back all pending mutations.
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for id, acc := range tx.pendingAccounts {
		for existingID, existing := range s.accounts {
			if existingID == id {
				continue
			}
			if existing.Provider == acc.Provider && existing.Issuer == acc.Issuer && existing.ProviderUserID == acc.ProviderUserID {
				if existing.UserID != acc.UserID {
					return socialite.ErrAlreadyLinkedToAnotherUser
				}
				return socialite.ErrProviderAlreadyLinked
			}
			if existing.UserID == acc.UserID && existing.Provider == acc.Provider && existing.Issuer == acc.Issuer {
				return socialite.ErrProviderAlreadyLinked
			}
		}
	}
	for uid, u := range tx.pendingUsers {
		s.users[uid] = u
	}
	for id := range tx.deletedAccounts {
		delete(s.accounts, id)
	}
	for id, acc := range tx.pendingAccounts {
		s.accounts[id] = acc
	}
	return nil
}

func (s *transactionalTestStore) CreateUser(ctx context.Context, uid string, reg socialite.RegistrationProfile) {
	if tx, ok := ctx.Value(testTxKey{}).(*testTxState); ok {
		tx.pendingUsers[uid] = reg
		return
	}
	s.mu.Lock()
	s.users[uid] = reg
	s.mu.Unlock()
}

func (s *transactionalTestStore) UserCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.users)
}

func (s *transactionalTestStore) AccountCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.accounts)
}

func (s *transactionalTestStore) snapshot(ctx context.Context) map[int64]socialite.SocialAccount {
	s.mu.Lock()
	out := make(map[int64]socialite.SocialAccount, len(s.accounts))
	for k, v := range s.accounts {
		out[k] = v
	}
	s.mu.Unlock()
	if tx, ok := ctx.Value(testTxKey{}).(*testTxState); ok {
		for k := range tx.deletedAccounts {
			delete(out, k)
		}
		for k, v := range tx.pendingAccounts {
			out[k] = v
		}
	}
	return out
}

func (s *transactionalTestStore) FindByProviderIdentity(ctx context.Context, provider, issuer, providerUserID string) (*socialite.SocialAccount, error) {
	for _, acc := range s.snapshot(ctx) {
		if acc.Provider == provider && acc.Issuer == issuer && acc.ProviderUserID == providerUserID {
			cp := acc
			return &cp, nil
		}
	}
	return nil, nil
}

func (s *transactionalTestStore) UserHasProvider(ctx context.Context, userID, provider, issuer string) (bool, error) {
	for _, acc := range s.snapshot(ctx) {
		if acc.UserID == userID && acc.Provider == provider && acc.Issuer == issuer {
			return true, nil
		}
	}
	return false, nil
}

func (s *transactionalTestStore) ListForUser(ctx context.Context, userID string) ([]socialite.SocialAccount, error) {
	var out []socialite.SocialAccount
	for _, acc := range s.snapshot(ctx) {
		if acc.UserID == userID {
			out = append(out, acc)
		}
	}
	return out, nil
}

func (s *transactionalTestStore) Insert(ctx context.Context, account socialite.SocialAccount) (socialite.SocialAccount, error) {
	if s.failOnInsert != nil {
		return socialite.SocialAccount{}, s.failOnInsert
	}
	snap := s.snapshot(ctx)
	for _, existing := range snap {
		if existing.Provider == account.Provider && existing.Issuer == account.Issuer && existing.ProviderUserID == account.ProviderUserID {
			if existing.UserID != account.UserID {
				return socialite.SocialAccount{}, socialite.ErrAlreadyLinkedToAnotherUser
			}
			return socialite.SocialAccount{}, socialite.ErrProviderAlreadyLinked
		}
		if existing.UserID == account.UserID && existing.Provider == account.Provider && existing.Issuer == account.Issuer {
			return socialite.SocialAccount{}, socialite.ErrProviderAlreadyLinked
		}
	}
	s.mu.Lock()
	account.ID = s.nextID
	s.nextID++
	s.mu.Unlock()
	if tx, ok := ctx.Value(testTxKey{}).(*testTxState); ok {
		tx.pendingAccounts[account.ID] = account
		return account, nil
	}
	s.mu.Lock()
	s.accounts[account.ID] = account
	s.mu.Unlock()
	return account, nil
}

func (s *transactionalTestStore) RefreshExisting(ctx context.Context, accountID int64, userID string, u socialite.RefreshUpdate) (socialite.SocialAccount, error) {
	snap := s.snapshot(ctx)
	existing, ok := snap[accountID]
	if !ok || existing.UserID != userID || existing.Provider != u.Provider || existing.Issuer != u.Issuer || existing.ProviderUserID != u.ProviderUserID {
		return socialite.SocialAccount{}, socialite.ErrNotFound
	}
	existing.Email = u.Email
	existing.Nickname = u.Nickname
	existing.AvatarURL = u.AvatarURL
	existing.UpdatedAt = u.Now
	if tx, ok := ctx.Value(testTxKey{}).(*testTxState); ok {
		tx.pendingAccounts[accountID] = existing
		return existing, nil
	}
	s.mu.Lock()
	s.accounts[accountID] = existing
	s.mu.Unlock()
	return existing, nil
}

func (s *transactionalTestStore) Unlink(context.Context, string, string, string, bool) error {
	return nil
}
func (s *transactionalTestStore) UnlinkByID(context.Context, string, int64, bool) error { return nil }
func (s *transactionalTestStore) UnlinkAllForUser(context.Context, string) (int64, error) {
	return 0, nil
}
func (s *transactionalTestStore) PurgeAllStoredTokens(context.Context, time.Time) (int64, error) {
	return 0, nil
}

func TestTransactionalRegistrationAtomicityAndCrossInstanceRace(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Insert failure after user creation rolls back the user.
	store1 := newTransactionalTestStore()
	store1.failOnInsert = errors.New("db insert boom")
	cfg1 := socialite.DefaultConfig()
	cfg1.Store = store1
	svc1, err := socialite.NewService(cfg1)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	_, err = svc1.ResolveLogin(ctx,
		&socialite.Profile{Provider: "github", ProviderUserID: "gh-rollback-1"},
		nil,
		func(txCtx context.Context, reg socialite.RegistrationProfile) (string, error) {
			store1.CreateUser(txCtx, "u-rollback-1", reg)
			return "u-rollback-1", nil
		},
	)
	if !errors.Is(err, socialite.ErrStorage) {
		t.Fatalf("expected ErrStorage on insert failure, got %v", err)
	}
	if store1.UserCount() != 0 || store1.AccountCount() != 0 {
		t.Fatalf("expected rollback on insert failure: users=%d accounts=%d", store1.UserCount(), store1.AccountCount())
	}

	// 2. Invalid user ID returned after user persistence rolls back the user.
	store2 := newTransactionalTestStore()
	cfg2 := socialite.DefaultConfig()
	cfg2.Store = store2
	svc2, err := socialite.NewService(cfg2)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	_, err = svc2.ResolveLogin(ctx,
		&socialite.Profile{Provider: "github", ProviderUserID: "gh-bad-id"},
		nil,
		func(txCtx context.Context, reg socialite.RegistrationProfile) (string, error) {
			store2.CreateUser(txCtx, "persisted-but-invalid", reg)
			return "bad\nid", nil
		},
	)
	if !errors.Is(err, socialite.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput, got %v", err)
	}
	if store2.UserCount() != 0 || store2.AccountCount() != 0 {
		t.Fatalf("expected rollback on invalid user id: users=%d accounts=%d", store2.UserCount(), store2.AccountCount())
	}

	// 3. Two independent Socialite instances concurrently resolving the same identity
	// against a shared transactional store converge to exactly one committed user and one link.
	shared := newTransactionalTestStore()
	cfgA := socialite.DefaultConfig()
	cfgA.Store = shared
	svcA, _ := socialite.NewService(cfgA)
	cfgB := socialite.DefaultConfig()
	cfgB.Store = shared
	svcB, _ := socialite.NewService(cfgB)

	barrier := make(chan struct{})
	var entered atomic.Int32
	var seq atomic.Int64
	createFn := func(txCtx context.Context, reg socialite.RegistrationProfile) (string, error) {
		if entered.Add(1) == 2 {
			close(barrier)
		}
		<-barrier
		uid := fmt.Sprintf("u-multi-%d", seq.Add(1))
		shared.CreateUser(txCtx, uid, reg)
		return uid, nil
	}

	var wg sync.WaitGroup
	results := make([]*socialite.Resolution, 2)
	errs := make([]error, 2)
	for i, inst := range []*socialite.Socialite{svcA, svcB} {
		wg.Add(1)
		go func(idx int, svc *socialite.Socialite) {
			defer wg.Done()
			results[idx], errs[idx] = svc.ResolveLogin(ctx,
				&socialite.Profile{Provider: "github", ProviderUserID: "gh-cross-inst"},
				nil,
				createFn,
			)
		}(i, inst)
	}
	wg.Wait()

	for i, e := range errs {
		if e != nil {
			t.Fatalf("instance %d failed: %v", i, e)
		}
	}
	if shared.UserCount() != 1 || shared.AccountCount() != 1 {
		t.Fatalf("expected 1 committed user and 1 account, got users=%d accounts=%d", shared.UserCount(), shared.AccountCount())
	}
	if results[0].UserID != results[1].UserID {
		t.Fatalf("instances converged to different users: %q vs %q", results[0].UserID, results[1].UserID)
	}
}

func TestTokenExchangeScopeFormatsAndFormFallback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	cases := []struct {
		name      string
		body      string
		wantScope string
		wantErr   bool
	}{
		{
			name:      "string scope",
			body:      `{"access_token":"tok1","scope":"read write"}`,
			wantScope: "read write",
		},
		{
			name:      "array scope (Linear)",
			body:      `{"access_token":"tok2","scope":["read","write","issues:create"]}`,
			wantScope: "read write issues:create",
		},
		{
			name:      "omitted scope",
			body:      `{"access_token":"tok3"}`,
			wantScope: "",
		},
		{
			name:      "null scope",
			body:      `{"access_token":"tok4","scope":null}`,
			wantScope: "",
		},
		{
			name:    "malformed array scope element",
			body:    `{"access_token":"tok5","scope":["read", 123]}`,
			wantErr: true,
		},
		{
			name:    "malformed object scope",
			body:    `{"access_token":"tok6","scope":{"read":true}}`,
			wantErr: true,
		},
		{
			name:      "form-encoded fallback (GitHub)",
			body:      `access_token=tok7&token_type=bearer&scope=read%3Auser+user%3Aemail`,
			wantScope: "read:user user:email",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer ts.Close()

			cfg := socialite.DefaultConfig()
			cfg.HTTPClient = ts.Client()
			cfg.Providers[socialite.ProviderLinear] = socialite.ProviderCredentials{
				ClientID: "cid",
				TokenURL: ts.URL,
			}
			svc, err := socialite.NewService(cfg)
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}
			tok, err := svc.ExchangeCode(ctx, socialite.ProviderLinear, "code1", "ver1", "https://app.test/cb")
			if tc.wantErr {
				if !errors.Is(err, socialite.ErrTokenExchange) {
					t.Fatalf("expected ErrTokenExchange, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ExchangeCode unexpected error: %v", err)
			}
			if tok.Scope != tc.wantScope {
				t.Fatalf("Scope = %q, want %q", tok.Scope, tc.wantScope)
			}
		})
	}
}

func TestAuthorizeURLScopeDelimiters(t *testing.T) {
	t.Parallel()

	cfg := socialite.DefaultConfig()
	cfg.Providers[socialite.ProviderLinear] = socialite.ProviderCredentials{
		ClientID: "lin-id",
		Scopes:   []string{"write"},
	}
	cfg.Providers[socialite.ProviderGitHub] = socialite.ProviderCredentials{
		ClientID: "gh-id",
		Scopes:   []string{"repo"},
	}
	svc, err := socialite.NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	cases := []struct {
		provider  string
		extra     []string
		wantScope string
	}{
		{
			provider:  socialite.ProviderLinear,
			extra:     []string{"issues:create"},
			wantScope: "read,write,issues:create",
		},
		{
			provider:  socialite.ProviderGitHub,
			extra:     []string{"gist"},
			wantScope: "read:user user:email repo gist",
		},
	}

	for _, tc := range cases {
		rawURL, _, err := svc.AuthorizeURL(tc.provider, "state1", "chal1", socialite.WithScopes(tc.extra...))
		if err != nil {
			t.Fatalf("AuthorizeURL(%s): %v", tc.provider, err)
		}
		parsed, err := url.Parse(rawURL)
		if err != nil {
			t.Fatalf("url.Parse: %v", err)
		}
		if got := parsed.Query().Get("scope"); got != tc.wantScope {
			t.Fatalf("%s scope = %q, want %q", tc.provider, got, tc.wantScope)
		}
	}
}

func TestIdentityLockRespectsContextCancellation(t *testing.T) {
	t.Parallel()

	svc, err := socialite.NewService(socialite.DefaultConfig())
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	started := make(chan struct{})
	release := make(chan struct{})
	firstDone := make(chan error, 1)

	go func() {
		_, err := svc.ResolveLogin(context.Background(),
			&socialite.Profile{Provider: "github", ProviderUserID: "gh-lock-1"},
			nil,
			func(context.Context, socialite.RegistrationProfile) (string, error) {
				close(started)
				<-release
				return "u-first", nil
			},
		)
		firstDone <- err
	}()

	<-started

	ctx2, cancel2 := context.WithCancel(context.Background())
	var secondCallbackCalled atomic.Bool
	secondDone := make(chan error, 1)
	go func() {
		_, err := svc.ResolveLogin(ctx2,
			&socialite.Profile{Provider: "github", ProviderUserID: "gh-lock-1"},
			nil,
			func(context.Context, socialite.RegistrationProfile) (string, error) {
				secondCallbackCalled.Store(true)
				return "u-second", nil
			},
		)
		secondDone <- err
	}()

	time.Sleep(15 * time.Millisecond)
	cancel2()

	select {
	case err := <-secondDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("second ResolveLogin did not abort promptly on context cancellation")
	}

	if secondCallbackCalled.Load() {
		t.Fatal("canceled ResolveLogin must not invoke createUser")
	}

	close(release)
	if err := <-firstDone; err != nil {
		t.Fatalf("first ResolveLogin failed: %v", err)
	}
}

func TestIdentityLockDetectsReentrancy(t *testing.T) {
	t.Parallel()

	svc, err := socialite.NewService(socialite.DefaultConfig())
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := svc.ResolveLogin(context.Background(),
			&socialite.Profile{Provider: "github", ProviderUserID: "gh-reenter-1"},
			nil,
			func(cbCtx context.Context, _ socialite.RegistrationProfile) (string, error) {
				_, linkErr := svc.LinkAccount(cbCtx, "u-1", &socialite.Profile{
					Provider:       "github",
					ProviderUserID: "gh-reenter-1",
				})
				return "u-1", linkErr
			},
		)
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, socialite.ErrCallback) {
			t.Fatalf("expected ErrCallback on re-entrant LinkAccount, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("re-entrant LinkAccount inside ResolveLogin deadlocked")
	}
}

func TestInjectedClockDoesNotDeadlockOnRegisterProvider(t *testing.T) {
	t.Parallel()

	var svc *socialite.Socialite
	var called atomic.Bool

	cfg := socialite.DefaultConfig()
	cfg.Now = func() time.Time {
		if svc != nil && called.CompareAndSwap(false, true) {
			_ = svc.RegisterProvider("clock-added", socialite.ProviderSpec{
				AuthorizeURL: "https://example.test/auth",
				TokenURL:     "https://example.test/token",
			}, nil)
		}
		return time.Unix(1_750_000_000, 0)
	}
	var err error
	svc, err = socialite.NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := svc.LinkAccount(context.Background(), "u-clock", &socialite.Profile{
			Provider:       "github",
			ProviderUserID: "gh-clock-1",
		})
		done <- err
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("LinkAccount failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("clock calling RegisterProvider deadlocked")
	}

	if !called.Load() {
		t.Fatal("expected injected clock to be called")
	}
}

func TestGitHubEmailsErrorPropagationAndPagination(t *testing.T) {
	t.Parallel()

	t.Run("transient failures propagate ErrProvider and do not erase stored email", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name     string
			status   int
			body     string
			canceled bool
		}{
			{name: "HTTP 500", status: http.StatusInternalServerError, body: `{"message":"boom"}`},
			{name: "HTTP 429", status: http.StatusTooManyRequests, body: `{"message":"rate limited"}`},
			{name: "invalid JSON", status: http.StatusOK, body: `not-json`},
			{name: "canceled", status: http.StatusOK, body: `[]`, canceled: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/user":
						_ = json.NewEncoder(w).Encode(map[string]any{"id": 55, "login": "octo"})
					case "/user/emails":
						w.WriteHeader(tc.status)
						_, _ = w.Write([]byte(tc.body))
					}
				}))
				defer ts.Close()

				cfg := socialite.DefaultConfig()
				cfg.HTTPClient = ts.Client()
				cfg.Providers[socialite.ProviderGitHub] = socialite.ProviderCredentials{
					ClientID:  "cid",
					UserURL:   ts.URL + "/user",
					EmailsURL: ts.URL + "/user/emails",
				}
				svc, _ := socialite.NewService(cfg)

				// Pre-link account with an existing email to ensure failed fetch never erases it.
				_, err := svc.LinkAccount(context.Background(), "u-55", &socialite.Profile{
					Provider: "github", ProviderUserID: "55", Email: "keep@example.com", EmailVerified: true,
				})
				if err != nil {
					t.Fatalf("LinkAccount: %v", err)
				}

				ctx := context.Background()
				if tc.canceled {
					var cancel context.CancelFunc
					ctx, cancel = context.WithCancel(ctx)
					cancel()
				}
				_, err = svc.FetchProfile(ctx, socialite.ProviderGitHub, "tok")
				if !errors.Is(err, socialite.ErrProvider) {
					t.Fatalf("expected ErrProvider for %s, got %v", tc.name, err)
				}

				stored, _ := svc.FindLink(context.Background(), socialite.ProviderGitHub, "55")
				if stored == nil || stored.Email != "keep@example.com" {
					t.Fatalf("stored email altered after transient failure: %+v", stored)
				}
			})
		}
	})

	t.Run("empty email list and 403 fallback safely", func(t *testing.T) {
		t.Parallel()
		for _, status := range []int{http.StatusOK, http.StatusForbidden} {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/user":
					_ = json.NewEncoder(w).Encode(map[string]any{"id": 56, "login": "octo", "email": "public@example.com"})
				case "/user/emails":
					w.WriteHeader(status)
					if status == http.StatusOK {
						_, _ = w.Write([]byte(`[]`))
					}
				}
			}))
			cfg := socialite.DefaultConfig()
			cfg.HTTPClient = ts.Client()
			cfg.Providers[socialite.ProviderGitHub] = socialite.ProviderCredentials{
				ClientID:  "cid",
				UserURL:   ts.URL + "/user",
				EmailsURL: ts.URL + "/user/emails",
			}
			svc, _ := socialite.NewService(cfg)
			prof, err := svc.FetchProfile(context.Background(), socialite.ProviderGitHub, "tok")
			ts.Close()
			if err != nil {
				t.Fatalf("status=%d unexpected err: %v", status, err)
			}
			if prof.Email != "public@example.com" || prof.EmailVerified {
				t.Fatalf("status=%d got (%q, %v), want (public@example.com, false)", status, prof.Email, prof.EmailVerified)
			}
		}
	})

	t.Run("paginated /user/emails selects primary verified from page 2", func(t *testing.T) {
		t.Parallel()
		var ts *httptest.Server
		ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/user":
				_ = json.NewEncoder(w).Encode(map[string]any{"id": 57, "login": "octo"})
			case "/user/emails":
				if r.URL.Query().Get("page") == "2" {
					_ = json.NewEncoder(w).Encode([]map[string]any{
						{"email": "primary@example.com", "primary": true, "verified": true},
					})
					return
				}
				w.Header().Set("Link", fmt.Sprintf(`<%s/user/emails?page=2>; rel="next", <%s/user/emails?page=2>; rel="last"`, ts.URL, ts.URL))
				_ = json.NewEncoder(w).Encode([]map[string]any{
					{"email": "secondary@example.com", "primary": false, "verified": true},
				})
			}
		}))
		defer ts.Close()

		cfg := socialite.DefaultConfig()
		cfg.HTTPClient = ts.Client()
		cfg.Providers[socialite.ProviderGitHub] = socialite.ProviderCredentials{
			ClientID:  "cid",
			UserURL:   ts.URL + "/user",
			EmailsURL: ts.URL + "/user/emails",
		}
		svc, _ := socialite.NewService(cfg)
		prof, err := svc.FetchProfile(context.Background(), socialite.ProviderGitHub, "tok")
		if err != nil {
			t.Fatalf("FetchProfile: %v", err)
		}
		if prof.Email != "primary@example.com" || !prof.EmailVerified {
			t.Fatalf("got (%q, %v), want (primary@example.com, true)", prof.Email, prof.EmailVerified)
		}
	})
}

func TestAllBuiltInProvidersNormalizeHTTP503ToErrProvider502(t *testing.T) {
	t.Parallel()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
	}))
	defer ts.Close()

	cfg := socialite.DefaultConfig()
	cfg.HTTPClient = ts.Client()
	cfg.AllowInsecureGitLabURL = true
	cfg.GitLabURL = ts.URL
	for _, p := range []string{
		socialite.ProviderGitHub,
		socialite.ProviderGoogle,
		socialite.ProviderDiscord,
		socialite.ProviderGitLab,
		socialite.ProviderLinear,
		socialite.ProviderX,
	} {
		cfg.Providers[p] = socialite.ProviderCredentials{
			ClientID:  "cid",
			UserURL:   ts.URL + "/" + p,
			EmailsURL: ts.URL + "/" + p + "/emails",
		}
	}
	svc, err := socialite.NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	for _, p := range []string{
		socialite.ProviderGitHub,
		socialite.ProviderGoogle,
		socialite.ProviderDiscord,
		socialite.ProviderGitLab,
		socialite.ProviderLinear,
		socialite.ProviderX,
	} {
		t.Run(p, func(t *testing.T) {
			_, err := svc.FetchProfile(context.Background(), p, "tok")
			if !errors.Is(err, socialite.ErrProvider) {
				t.Fatalf("%s: expected ErrProvider, got %v", p, err)
			}
			var sErr *socialite.Error
			if !errors.As(err, &sErr) || sErr.StatusCode() != http.StatusBadGateway {
				t.Fatalf("%s: expected 502 status, got %v", p, err)
			}
		})
	}
}

func TestRegisterProviderRoundTripsThroughConfig(t *testing.T) {
	t.Parallel()

	first, err := socialite.NewService(socialite.DefaultConfig())
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	customFetcher := func(context.Context, *http.Client, string) (*socialite.Profile, error) {
		return &socialite.Profile{ProviderUserID: "acme-1", Name: "Acme User"}, nil
	}
	if err := first.RegisterProvider("acme", socialite.ProviderSpec{
		Issuer:         "https://id.acme.test",
		AuthorizeURL:   "https://id.acme.test/auth",
		TokenURL:       "https://id.acme.test/token",
		DefaultScopes:  []string{"openid", "profile"},
		ScopeSeparator: ",",
		FetchUser:      customFetcher,
	}, &socialite.ProviderCredentials{ClientID: "acme-cid"}); err != nil {
		t.Fatalf("RegisterProvider acme: %v", err)
	}

	// Replace built-in github spec too.
	if err := first.RegisterProvider("github", socialite.ProviderSpec{
		Issuer:       "https://ghe.acme.test",
		AuthorizeURL: "https://ghe.acme.test/login/oauth/authorize",
		TokenURL:     "https://ghe.acme.test/login/oauth/access_token",
		FetchUser: func(context.Context, *http.Client, string) (*socialite.Profile, error) {
			return &socialite.Profile{ProviderUserID: "ghe-42", Name: "GHE User"}, nil
		},
	}, &socialite.ProviderCredentials{ClientID: "ghe-cid"}); err != nil {
		t.Fatalf("RegisterProvider github: %v", err)
	}

	second, err := socialite.NewService(first.Config())
	if err != nil {
		t.Fatalf("NewService(first.Config()): %v", err)
	}

	authURL, _, err := second.AuthorizeURL("acme", "s1", "c1")
	if err != nil {
		t.Fatalf("second.AuthorizeURL(acme): %v", err)
	}
	parsed, _ := url.Parse(authURL)
	if parsed.Query().Get("scope") != "openid,profile" || parsed.Host != "id.acme.test" {
		t.Fatalf("unexpected reconstructed acme URL: %s", authURL)
	}

	prof, err := second.FetchProfile(context.Background(), "acme", "tok")
	if err != nil || prof.ProviderUserID != "acme-1" || prof.Issuer != "https://id.acme.test" {
		t.Fatalf("unexpected reconstructed acme profile: %+v err=%v", prof, err)
	}

	ghProf, err := second.FetchProfile(context.Background(), "github", "tok")
	if err != nil || ghProf.ProviderUserID != "ghe-42" || ghProf.Issuer != "https://ghe.acme.test" {
		t.Fatalf("unexpected reconstructed replaced github profile: %+v err=%v", ghProf, err)
	}
}

func TestDuplicateNormalizedCustomSpecsRejected(t *testing.T) {
	t.Parallel()

	for _, keys := range [][2]string{
		{"custom", "Custom"},
		{"custom", " custom "},
	} {
		cfg := socialite.DefaultConfig()
		cfg.CustomSpecs = map[string]socialite.ProviderSpec{
			keys[0]: {AuthorizeURL: "https://a.test/auth"},
			keys[1]: {AuthorizeURL: "https://b.test/auth"},
		}
		if _, err := socialite.NewService(cfg); !errors.Is(err, socialite.ErrInvalidConfig) {
			t.Fatalf("keys %v: expected ErrInvalidConfig, got %v", keys, err)
		}
	}
}

func TestErrorIsShallowAndNilSafe(t *testing.T) {
	t.Parallel()

	wrappedSource := fmt.Errorf("outer: %w", socialite.ErrNotFound)
	if !errors.Is(wrappedSource, socialite.ErrNotFound) {
		t.Fatal("wrapped source should match sentinel")
	}

	wrappedTarget := fmt.Errorf("other wrapper: %w", socialite.ErrNotFound)
	if errors.Is(socialite.ErrNotFound, wrappedTarget) {
		t.Fatal("sentinel must not match an independently wrapped target")
	}

	var nilErr *socialite.Error
	if errors.Is(socialite.ErrNotFound, nilErr) {
		t.Fatal("sentinel must not match typed nil *Error")
	}
	if nilErr.Is(socialite.ErrNotFound) {
		t.Fatal("typed nil receiver must return false without panicking")
	}
}

func TestZeroValueMemoryAccountStoreInsertAndRetrieve(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var store socialite.MemoryAccountStore
	a1, err := store.Insert(ctx, socialite.SocialAccount{
		UserID: "u1", Provider: "github", ProviderUserID: "100",
	})
	if err != nil {
		t.Fatalf("first Insert on zero-value store failed: %v", err)
	}
	a2, err := store.Insert(ctx, socialite.SocialAccount{
		UserID: "u2", Provider: "github", ProviderUserID: "200",
	})
	if err != nil {
		t.Fatalf("second Insert on zero-value store failed: %v", err)
	}
	if a1.ID == 0 || a2.ID == 0 || a1.ID == a2.ID {
		t.Fatalf("expected nonzero distinct IDs, got %d and %d", a1.ID, a2.ID)
	}
	got, err := store.FindByProviderIdentity(ctx, "github", "", "200")
	if err != nil || got == nil || got.ID != a2.ID {
		t.Fatalf("FindByProviderIdentity = (%+v, %v)", got, err)
	}
}
