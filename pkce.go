package socialite

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// PKCEPair holds an RFC 7636 PKCE verifier and S256 challenge.
type PKCEPair struct {
	Verifier  string
	Challenge string
	Method    string
}

// GeneratePKCE generates a cryptographically random 32-byte URL-safe verifier and its S256 challenge.
func GeneratePKCE() (PKCEPair, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return PKCEPair{}, fmt.Errorf("generate PKCE verifier: %w", err)
	}
	verifier := base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	return PKCEPair{
		Verifier:  verifier,
		Challenge: challenge,
		Method:    "S256",
	}, nil
}

// VerifyPKCE verifies that verifier produces challenge under S256 in constant time.
func VerifyPKCE(verifier, challenge string) bool {
	if verifier == "" || challenge == "" {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	expected := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(expected), []byte(challenge)) == 1
}

// GenerateState generates a cryptographically random 32-byte URL-safe CSRF state token.
func GenerateState() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate OAuth state: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// OAuthStatePayload is serialized inside the signed CSRF state cookie.
type OAuthStatePayload struct {
	State        string `json:"s"`
	CodeVerifier string `json:"v"`
	Provider     string `json:"p"`
	RedirectURI  string `json:"r,omitempty"`
	IssuedAt     int64  `json:"t"`
}

// EncodeStateCookie serializes and HMAC-SHA256 signs an OAuthStatePayload.
func EncodeStateCookie(payload OAuthStatePayload, secret string) (string, error) {
	if strings.TrimSpace(secret) == "" {
		return "", fmt.Errorf("state cookie signing secret must not be empty")
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal state payload: %w", err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	sig := signState(encoded, secret)
	return encoded + "." + sig, nil
}

// DecodeStateCookie verifies the HMAC-SHA256 signature and decodes an OAuthStatePayload.
func DecodeStateCookie(cookieVal, secret string, now time.Time, ttl time.Duration) (OAuthStatePayload, bool) {
	if strings.TrimSpace(secret) == "" || strings.TrimSpace(cookieVal) == "" {
		return OAuthStatePayload{}, false
	}
	encoded, sig, ok := strings.Cut(strings.TrimSpace(cookieVal), ".")
	if !ok || encoded == "" || sig == "" || strings.Contains(sig, ".") {
		return OAuthStatePayload{}, false
	}
	expectedSig := signState(encoded, secret)
	if subtle.ConstantTimeCompare([]byte(sig), []byte(expectedSig)) != 1 {
		return OAuthStatePayload{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(raw) > 4096 {
		return OAuthStatePayload{}, false
	}
	var payload OAuthStatePayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return OAuthStatePayload{}, false
	}
	if payload.State == "" || payload.CodeVerifier == "" || payload.Provider == "" || payload.IssuedAt <= 0 {
		return OAuthStatePayload{}, false
	}
	if ttl > 0 {
		age := now.Unix() - payload.IssuedAt
		// Reject expired cookies and timestamps more than 60s in the future.
		if age < -60 || age > int64(ttl.Seconds()) {
			return OAuthStatePayload{}, false
		}
	}
	return payload, true
}

func signState(encoded, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte("socialite:state:v1:"))
	_, _ = mac.Write([]byte(encoded))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
