package socialite

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	maxUserIDBytes         = 128
	maxProviderBytes       = 64
	maxIssuerBytes         = 255
	maxProviderUserIDBytes = 255
	maxEmailBytes          = 254
	maxNameBytes           = 255
	maxNicknameBytes       = 128
	maxAvatarURLBytes      = 2048
)

// EncryptedToken wraps an encrypted OAuth token and redacts ciphertext in String/GoString/JSON.
type EncryptedToken struct {
	ciphertext string
}

// NewEncryptedToken wraps ciphertext in a redacted EncryptedToken.
func NewEncryptedToken(ciphertext string) *EncryptedToken {
	if ciphertext == "" {
		return nil
	}
	return &EncryptedToken{ciphertext: ciphertext}
}

// Ciphertext returns the underlying encrypted payload.
func (t *EncryptedToken) Ciphertext() string {
	if t == nil {
		return ""
	}
	return t.ciphertext
}

// String redacts ciphertext from logs and fmt output.
func (t *EncryptedToken) String() string {
	return "[REDACTED]"
}

// GoString redacts ciphertext from %#v output.
func (t *EncryptedToken) GoString() string {
	return `"[REDACTED]"`
}

// TokenCipher encrypts and decrypts OAuth tokens when StoreTokens is enabled.
type TokenCipher interface {
	Encrypt(ctx context.Context, plaintext string) (string, error)
	Decrypt(ctx context.Context, ciphertext string) (string, error)
}

// AESGCMTokenCipher is a standalone AES-256-GCM TokenCipher derived from a secret string.
type AESGCMTokenCipher struct {
	key [32]byte
}

// NewAESGCMTokenCipher creates an AES-256-GCM cipher keyed by SHA-256(secret).
func NewAESGCMTokenCipher(secret string) *AESGCMTokenCipher {
	return &AESGCMTokenCipher{key: sha256.Sum256([]byte("socialite:token:v1:" + secret))}
}

func (c *AESGCMTokenCipher) Encrypt(_ context.Context, plaintext string) (string, error) {
	block, err := aes.NewCipher(c.key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (c *AESGCMTokenCipher) Decrypt(_ context.Context, ciphertext string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(c.key[:])
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", fmt.Errorf("ciphertext too short")
	}
	nonce, body := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, body, nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// SocialAccount represents a linked provider identity persisted for a local user.
type SocialAccount struct {
	ID                    int64           `json:"id"`
	UserID                string          `json:"userId"`
	Provider              string          `json:"provider"`
	Issuer                string          `json:"issuer"`
	ProviderUserID        string          `json:"providerUserId"`
	Email                 string          `json:"email,omitempty"`
	Nickname              string          `json:"nickname,omitempty"`
	AvatarURL             string          `json:"avatarUrl,omitempty"`
	AccessTokenEncrypted  *EncryptedToken `json:"-"`
	RefreshTokenEncrypted *EncryptedToken `json:"-"`
	ExpiresAt             *int64          `json:"expiresAt,omitempty"`
	CreatedAt             time.Time       `json:"createdAt"`
	UpdatedAt             time.Time       `json:"updatedAt"`
}

// String redacts any encrypted token fields.
func (a SocialAccount) String() string {
	acc := "<nil>"
	if a.AccessTokenEncrypted != nil {
		acc = "[REDACTED]"
	}
	ref := "<nil>"
	if a.RefreshTokenEncrypted != nil {
		ref = "[REDACTED]"
	}
	return fmt.Sprintf(
		"SocialAccount{ID:%d, UserID:%q, Provider:%q, Issuer:%q, ProviderUserID:%q, AccessTokenEncrypted:%s, RefreshTokenEncrypted:%s}",
		a.ID, a.UserID, a.Provider, a.Issuer, a.ProviderUserID, acc, ref,
	)
}

// GoString redacts any encrypted token fields for %#v formatting.
func (a SocialAccount) GoString() string {
	return a.String()
}

func cloneSocialAccount(a SocialAccount) SocialAccount {
	out := a
	if a.AccessTokenEncrypted != nil {
		out.AccessTokenEncrypted = NewEncryptedToken(a.AccessTokenEncrypted.Ciphertext())
	}
	if a.RefreshTokenEncrypted != nil {
		out.RefreshTokenEncrypted = NewEncryptedToken(a.RefreshTokenEncrypted.Ciphertext())
	}
	if a.ExpiresAt != nil {
		v := *a.ExpiresAt
		out.ExpiresAt = &v
	}
	return out
}

// ExistingEmailUser is returned by findUserByEmail during ResolveLogin.
type ExistingEmailUser struct {
	UserID        string
	EmailVerified bool
}

// RegistrationProfile is the sanitized, token-free profile passed to createUser during ResolveLogin.
// VerifiedEmail and UnverifiedEmail are strictly separated so host code cannot accidentally mark
// an unverified provider email as verified.
type RegistrationProfile struct {
	Provider        string
	Issuer          string
	ProviderUserID  string
	Name            string
	Nickname        string
	VerifiedEmail   string
	UnverifiedEmail string
	AvatarURL       string
}

// ResolutionKind describes how ResolveLogin resolved a social callback.
type ResolutionKind string

const (
	ResolutionExistingLink          ResolutionKind = "existing_link"
	ResolutionLinkedByVerifiedEmail ResolutionKind = "linked_by_verified_email"
	ResolutionCreated               ResolutionKind = "created"
)

// Resolution is returned by ResolveLogin.
type Resolution struct {
	Kind    ResolutionKind
	UserID  string
	Account SocialAccount
}

// AccountStore persists SocialAccount links. Implementations must be concurrency-safe.
// Persistent database stores should enforce uniqueness on (provider, issuer, provider_user_id)
// and (user_id, provider, issuer).
type AccountStore interface {
	FindByProviderIdentity(ctx context.Context, provider, issuer, providerUserID string) (*SocialAccount, error)
	UserHasProvider(ctx context.Context, userID, provider, issuer string) (bool, error)
	ListForUser(ctx context.Context, userID string) ([]SocialAccount, error)
	Insert(ctx context.Context, account SocialAccount) (SocialAccount, error)
	RefreshExisting(ctx context.Context, accountID int64, userID string, update RefreshUpdate) (SocialAccount, error)
	Unlink(ctx context.Context, userID, provider, issuer string, hasOtherAuthMethod bool) error
	UnlinkByID(ctx context.Context, userID string, accountID int64, hasOtherAuthMethod bool) error
	UnlinkAllForUser(ctx context.Context, userID string) (int64, error)
	PurgeAllStoredTokens(ctx context.Context, now time.Time) (int64, error)
}

// TransactionalAccountStore is optionally implemented by AccountStore backends that support
// running ResolveLogin's user creation and social account insertion in a single transaction.
type TransactionalAccountStore interface {
	WithTransaction(ctx context.Context, fn func(ctx context.Context) error) error
}

// RefreshUpdate describes an update-only refresh of an existing social link.
type RefreshUpdate struct {
	Provider       string
	Issuer         string
	ProviderUserID string
	Email          string
	Nickname       string
	AvatarURL      string
	StoreTokens    bool
	AccessToken    *EncryptedToken
	RefreshToken   *EncryptedToken
	ExpiresAt      *int64
	Now            time.Time
}

// MemoryAccountStore is a thread-safe in-memory AccountStore implementation.
type MemoryAccountStore struct {
	mu       sync.RWMutex
	nextID   int64
	accounts map[int64]SocialAccount
}

// NewMemoryAccountStore creates an empty thread-safe in-memory AccountStore.
func NewMemoryAccountStore() *MemoryAccountStore {
	return &MemoryAccountStore{
		nextID:   1,
		accounts: make(map[int64]SocialAccount),
	}
}

func (m *MemoryAccountStore) FindByProviderIdentity(ctx context.Context, provider, issuer, providerUserID string) (*SocialAccount, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, acc := range m.accounts {
		if acc.Provider == provider && acc.Issuer == issuer && acc.ProviderUserID == providerUserID {
			cp := cloneSocialAccount(acc)
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *MemoryAccountStore) UserHasProvider(ctx context.Context, userID, provider, issuer string) (bool, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return false, err
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, acc := range m.accounts {
		if acc.UserID == userID && acc.Provider == provider && acc.Issuer == issuer {
			return true, nil
		}
	}
	return false, nil
}

func (m *MemoryAccountStore) ListForUser(ctx context.Context, userID string) ([]SocialAccount, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []SocialAccount
	for _, acc := range m.accounts {
		if acc.UserID == userID {
			out = append(out, cloneSocialAccount(acc))
		}
	}
	slices.SortFunc(out, func(a, b SocialAccount) int {
		if !a.CreatedAt.Equal(b.CreatedAt) {
			if a.CreatedAt.Before(b.CreatedAt) {
				return -1
			}
			return 1
		}
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	return out, nil
}

func (m *MemoryAccountStore) Insert(ctx context.Context, account SocialAccount) (SocialAccount, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return SocialAccount{}, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.accounts == nil {
		m.accounts = make(map[int64]SocialAccount)
		if m.nextID <= 0 {
			m.nextID = 1
		}
	}
	for _, existing := range m.accounts {
		if existing.Provider == account.Provider && existing.Issuer == account.Issuer && existing.ProviderUserID == account.ProviderUserID {
			if existing.UserID != account.UserID {
				return SocialAccount{}, ErrAlreadyLinkedToAnotherUser
			}
			return SocialAccount{}, ErrProviderAlreadyLinked
		}
		if existing.UserID == account.UserID && existing.Provider == account.Provider && existing.Issuer == account.Issuer {
			return SocialAccount{}, ErrProviderAlreadyLinked
		}
	}
	cp := cloneSocialAccount(account)
	cp.ID = m.nextID
	m.nextID++
	m.accounts[cp.ID] = cp
	return cloneSocialAccount(cp), nil
}

func (m *MemoryAccountStore) RefreshExisting(ctx context.Context, accountID int64, userID string, u RefreshUpdate) (SocialAccount, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return SocialAccount{}, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.accounts[accountID]
	if !ok || existing.UserID != userID || existing.Provider != u.Provider || existing.Issuer != u.Issuer || existing.ProviderUserID != u.ProviderUserID {
		return SocialAccount{}, ErrNotFound
	}
	existing.Email = u.Email
	existing.Nickname = u.Nickname
	existing.AvatarURL = u.AvatarURL
	existing.UpdatedAt = u.Now

	if u.StoreTokens {
		if u.AccessToken != nil {
			existing.AccessTokenEncrypted = NewEncryptedToken(u.AccessToken.Ciphertext())
			if u.ExpiresAt != nil {
				v := *u.ExpiresAt
				existing.ExpiresAt = &v
			} else {
				existing.ExpiresAt = nil
			}
		}
		if u.RefreshToken != nil {
			existing.RefreshTokenEncrypted = NewEncryptedToken(u.RefreshToken.Ciphertext())
		}
	} else {
		existing.AccessTokenEncrypted = nil
		existing.RefreshTokenEncrypted = nil
		existing.ExpiresAt = nil
	}

	m.accounts[accountID] = existing
	return cloneSocialAccount(existing), nil
}

func (m *MemoryAccountStore) Unlink(ctx context.Context, userID, provider, issuer string, hasOtherAuthMethod bool) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var matched []int64
	remaining := 0
	for id, acc := range m.accounts {
		if acc.UserID != userID {
			continue
		}
		if acc.Provider == provider && acc.Issuer == issuer {
			matched = append(matched, id)
		} else {
			remaining++
		}
	}
	if len(matched) == 0 {
		return ErrNotFound
	}
	if !hasOtherAuthMethod && remaining == 0 {
		return ErrCannotUnlinkLastAuthMethod
	}
	for _, id := range matched {
		delete(m.accounts, id)
	}
	return nil
}

func (m *MemoryAccountStore) UnlinkByID(ctx context.Context, userID string, accountID int64, hasOtherAuthMethod bool) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	target, ok := m.accounts[accountID]
	if !ok || target.UserID != userID {
		return ErrNotFound
	}
	if !hasOtherAuthMethod {
		remaining := 0
		for id, acc := range m.accounts {
			if acc.UserID == userID && id != accountID {
				remaining++
			}
		}
		if remaining == 0 {
			return ErrCannotUnlinkLastAuthMethod
		}
	}
	delete(m.accounts, accountID)
	return nil
}

func (m *MemoryAccountStore) UnlinkAllForUser(ctx context.Context, userID string) (int64, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var deleted int64
	for id, acc := range m.accounts {
		if acc.UserID == userID {
			delete(m.accounts, id)
			deleted++
		}
	}
	return deleted, nil
}

func (m *MemoryAccountStore) PurgeAllStoredTokens(ctx context.Context, now time.Time) (int64, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var updated int64
	for id, acc := range m.accounts {
		if acc.AccessTokenEncrypted != nil || acc.RefreshTokenEncrypted != nil || acc.ExpiresAt != nil {
			acc.AccessTokenEncrypted = nil
			acc.RefreshTokenEncrypted = nil
			acc.ExpiresAt = nil
			acc.UpdatedAt = now
			m.accounts[id] = acc
			updated++
		}
	}
	return updated, nil
}

// Validation helpers mirroring laravel-rust-socialite.

func validateUserID(userID string) (string, error) {
	trimmed := strings.TrimSpace(userID)
	if len(trimmed) == 0 || len(trimmed) > maxUserIDBytes || hasASCIIControl(trimmed) {
		return "", wrapError(ErrInvalidInput, fmt.Sprintf("user_id must be 1..=%d non-control bytes", maxUserIDBytes), nil)
	}
	return trimmed, nil
}

func normalizeProvider(provider string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(provider))
	if len(norm) == 0 || len(norm) > maxProviderBytes {
		return "", wrapError(ErrInvalidInput, fmt.Sprintf("provider must be 1..=%d ASCII lowercase/digit/'-'/'_' bytes", maxProviderBytes), nil)
	}
	for i := 0; i < len(norm); i++ {
		b := norm[i]
		if !((b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-') {
			return "", wrapError(ErrInvalidInput, fmt.Sprintf("provider must be 1..=%d ASCII lowercase/digit/'-'/'_' bytes", maxProviderBytes), nil)
		}
	}
	return norm, nil
}

func validateProviderUserID(id string) (string, error) {
	trimmed := strings.TrimSpace(id)
	if len(trimmed) == 0 || len(trimmed) > maxProviderUserIDBytes || hasASCIIControl(trimmed) {
		return "", wrapError(ErrInvalidInput, fmt.Sprintf("provider_user_id must be 1..=%d non-control bytes", maxProviderUserIDBytes), nil)
	}
	return trimmed, nil
}

func validateOptionalEmail(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if len(trimmed) > maxEmailBytes || hasASCIIControl(trimmed) {
		return "", wrapError(ErrInvalidInput, fmt.Sprintf("email must be at most %d non-control bytes", maxEmailBytes), nil)
	}
	return strings.ToLower(trimmed), nil
}

func sanitizeCosmeticText(raw string, maxBytes int) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxBytes || hasASCIIControl(trimmed) {
		return ""
	}
	return trimmed
}

func sanitizeAvatarURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxAvatarURLBytes || hasASCIIControl(trimmed) {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return ""
	}
	if !strings.EqualFold(parsed.Scheme, "https") || parsed.Hostname() == "" || parsed.User != nil {
		return ""
	}
	return trimmed
}

func hasASCIIControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}
