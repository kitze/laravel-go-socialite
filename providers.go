package socialite

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Built-in OAuth provider names.
const (
	ProviderGitHub  = "github"
	ProviderGoogle  = "google"
	ProviderDiscord = "discord"
	ProviderGitLab  = "gitlab"
	ProviderLinear  = "linear"
	ProviderX       = "x"
)

const (
	maxProviderResponseBytes = 1 << 20 // 1 MiB
	maxGitHubEmailPages      = 10
)

type providerHTTPError struct {
	statusCode int
}

func (e *providerHTTPError) Error() string {
	return fmt.Sprintf("provider returned HTTP %d", e.statusCode)
}

// Token holds OAuth 2.0 tokens returned from the token endpoint.
// String redacts AccessToken and RefreshToken.
type Token struct {
	AccessToken  string `json:"-"`
	RefreshToken string `json:"-"`
	TokenType    string `json:"token_type,omitempty"`
	Scope        string `json:"scope,omitempty"`
	ExpiresIn    int64  `json:"expires_in,omitempty"`
	ExpiresAt    *int64 `json:"expires_at,omitempty"`
	IDToken      string `json:"-"`
}

func (t Token) String() string {
	acc := ""
	if t.AccessToken != "" {
		acc = "[REDACTED]"
	}
	ref := ""
	if t.RefreshToken != "" {
		ref = "[REDACTED]"
	}
	return fmt.Sprintf("Token{AccessToken:%q, RefreshToken:%q, TokenType:%q, ExpiresIn:%d}", acc, ref, t.TokenType, t.ExpiresIn)
}

// GoString redacts OAuth token fields for %#v formatting.
func (t Token) GoString() string {
	return t.String()
}

// Profile is a normalized social user profile returned by OAuth callback / FetchProfile.
// AccessToken and RefreshToken are omitted from JSON and redacted in String().
type Profile struct {
	Provider       string         `json:"provider"`
	Issuer         string         `json:"issuer,omitempty"`
	ProviderUserID string         `json:"providerUserId"`
	Name           string         `json:"name,omitempty"`
	Nickname       string         `json:"nickname,omitempty"`
	Email          string         `json:"email,omitempty"`
	EmailVerified  bool           `json:"emailVerified"`
	AvatarURL      string         `json:"avatarUrl,omitempty"`
	AccessToken    string         `json:"-"`
	RefreshToken   string         `json:"-"`
	ExpiresAt      *int64         `json:"expiresAt,omitempty"`
	Raw            map[string]any `json:"raw,omitempty"`
}

// String redacts OAuth tokens so accidental logging never leaks credentials.
func (p Profile) String() string {
	acc := ""
	if p.AccessToken != "" {
		acc = "[REDACTED]"
	}
	ref := ""
	if p.RefreshToken != "" {
		ref = "[REDACTED]"
	}
	return fmt.Sprintf(
		"Profile{Provider:%q, Issuer:%q, ProviderUserID:%q, Name:%q, Nickname:%q, Email:%q, EmailVerified:%v, AccessToken:%q, RefreshToken:%q}",
		p.Provider, p.Issuer, p.ProviderUserID, p.Name, p.Nickname, p.Email, p.EmailVerified, acc, ref,
	)
}

// GoString redacts OAuth tokens for %#v formatting.
func (p Profile) GoString() string {
	return p.String()
}

// NormalizedEmail returns the trimmed lowercase email if present.
func (p Profile) NormalizedEmail() string {
	return strings.ToLower(strings.TrimSpace(p.Email))
}

// ProviderSpec defines an OAuth 2.0 provider's endpoints, scopes, and profile fetcher.
type ProviderSpec struct {
	Name          string
	Issuer        string
	AuthorizeURL  string
	TokenURL      string
	DefaultScopes []string
	// ScopeSeparator joins OAuth scopes in AuthorizeURL (defaults to " " when empty; e.g. "," for Linear).
	ScopeSeparator string
	// UseBasicAuthForToken sends client_id:client_secret via HTTP Basic auth (required by X OAuth2 confidential clients).
	UseBasicAuthForToken bool
	// FetchUser fetches the normalized Profile given a valid access token and HTTP client.
	FetchUser func(ctx context.Context, client *http.Client, accessToken string) (*Profile, error)
}

// Built-in provider specs.

func githubSpec(creds ProviderCredentials) ProviderSpec {
	authURL := firstNonEmpty(creds.AuthorizeURL, "https://github.com/login/oauth/authorize")
	tokenURL := firstNonEmpty(creds.TokenURL, "https://github.com/login/oauth/access_token")
	userURL := firstNonEmpty(creds.UserURL, "https://api.github.com/user")
	emailsURL := firstNonEmpty(creds.EmailsURL, "https://api.github.com/user/emails")

	return ProviderSpec{
		Name:          ProviderGitHub,
		AuthorizeURL:  authURL,
		TokenURL:      tokenURL,
		DefaultScopes: []string{"read:user", "user:email"},
		FetchUser: func(ctx context.Context, client *http.Client, accessToken string) (*Profile, error) {
			return fetchGitHubProfile(ctx, client, accessToken, userURL, emailsURL)
		},
	}
}

func googleSpec(creds ProviderCredentials) ProviderSpec {
	authURL := firstNonEmpty(creds.AuthorizeURL, "https://accounts.google.com/o/oauth2/v2/auth")
	tokenURL := firstNonEmpty(creds.TokenURL, "https://oauth2.googleapis.com/token")
	userURL := firstNonEmpty(creds.UserURL, "https://openidconnect.googleapis.com/v1/userinfo")

	return ProviderSpec{
		Name:          ProviderGoogle,
		AuthorizeURL:  authURL,
		TokenURL:      tokenURL,
		DefaultScopes: []string{"openid", "email", "profile"},
		FetchUser: func(ctx context.Context, client *http.Client, accessToken string) (*Profile, error) {
			return fetchGoogleProfile(ctx, client, accessToken, userURL)
		},
	}
}

func discordSpec(creds ProviderCredentials) ProviderSpec {
	authURL := firstNonEmpty(creds.AuthorizeURL, "https://discord.com/oauth2/authorize")
	tokenURL := firstNonEmpty(creds.TokenURL, "https://discord.com/api/oauth2/token")
	userURL := firstNonEmpty(creds.UserURL, "https://discord.com/api/v10/users/@me")

	return ProviderSpec{
		Name:          ProviderDiscord,
		AuthorizeURL:  authURL,
		TokenURL:      tokenURL,
		DefaultScopes: []string{"identify", "email"},
		FetchUser: func(ctx context.Context, client *http.Client, accessToken string) (*Profile, error) {
			raw, err := getJSONObject(ctx, client, userURL, accessToken)
			if err != nil {
				return nil, err
			}
			return ParseDiscordProfile(raw)
		},
	}
}

func gitlabSpec(baseURL string, creds ProviderCredentials) ProviderSpec {
	base := strings.TrimRight(baseURL, "/")
	authURL := firstNonEmpty(creds.AuthorizeURL, base+"/oauth/authorize")
	tokenURL := firstNonEmpty(creds.TokenURL, base+"/oauth/token")
	userURL := firstNonEmpty(creds.UserURL, base+"/api/v4/user")

	return ProviderSpec{
		Name:          ProviderGitLab,
		Issuer:        base,
		AuthorizeURL:  authURL,
		TokenURL:      tokenURL,
		DefaultScopes: []string{"read_user"},
		FetchUser: func(ctx context.Context, client *http.Client, accessToken string) (*Profile, error) {
			raw, err := getJSONObject(ctx, client, userURL, accessToken)
			if err != nil {
				return nil, err
			}
			profile, err := ParseGitLabProfile(raw)
			if err != nil {
				return nil, err
			}
			profile.Issuer = base
			return profile, nil
		},
	}
}

func linearSpec(creds ProviderCredentials) ProviderSpec {
	authURL := firstNonEmpty(creds.AuthorizeURL, "https://linear.app/oauth/authorize")
	tokenURL := firstNonEmpty(creds.TokenURL, "https://api.linear.app/oauth/token")
	userURL := firstNonEmpty(creds.UserURL, "https://api.linear.app/graphql")

	return ProviderSpec{
		Name:           ProviderLinear,
		AuthorizeURL:   authURL,
		TokenURL:       tokenURL,
		DefaultScopes:  []string{"read"},
		ScopeSeparator: ",",
		FetchUser: func(ctx context.Context, client *http.Client, accessToken string) (*Profile, error) {
			payload := map[string]string{
				"query": "{ viewer { id name displayName email avatarUrl } }",
			}
			raw, err := postJSONObject(ctx, client, userURL, accessToken, payload)
			if err != nil {
				return nil, err
			}
			return ParseLinearProfile(raw)
		},
	}
}

func xSpec(creds ProviderCredentials) ProviderSpec {
	authURL := firstNonEmpty(creds.AuthorizeURL, "https://x.com/i/oauth2/authorize")
	tokenURL := firstNonEmpty(creds.TokenURL, "https://api.x.com/2/oauth2/token")
	userURL := firstNonEmpty(creds.UserURL, "https://api.x.com/2/users/me?user.fields=profile_image_url,username,name")

	return ProviderSpec{
		Name:                 ProviderX,
		AuthorizeURL:         authURL,
		TokenURL:             tokenURL,
		DefaultScopes:        []string{"users.read", "tweet.read"},
		UseBasicAuthForToken: true,
		FetchUser: func(ctx context.Context, client *http.Client, accessToken string) (*Profile, error) {
			raw, err := getJSONObject(ctx, client, userURL, accessToken)
			if err != nil {
				return nil, err
			}
			return ParseXProfile(raw)
		},
	}
}

func fetchGitHubProfile(ctx context.Context, client *http.Client, accessToken, userURL, emailsURL string) (*Profile, error) {
	raw, err := getJSONObject(ctx, client, userURL, accessToken)
	if err != nil {
		return nil, wrapError(ErrProvider, "could not fetch GitHub profile", err)
	}
	id, err := requiredProfileID(raw, "GitHub")
	if err != nil {
		return nil, err
	}

	login := nonEmptyMapString(raw, "login")
	name := nonEmptyMapString(raw, "name")
	if name == "" {
		name = login
	}
	avatar := nonEmptyMapString(raw, "avatar_url")

	// Resolve verified email via /user/emails (GitHub /user email field does not assert verification).
	var email string
	var verified bool

	emails, err := fetchGitHubEmails(ctx, client, emailsURL, accessToken)
	if err != nil {
		// Only treat 403/404 on the optional /user/emails resource (e.g. token lacks user:email scope)
		// as an absent email list; propagate transport errors, cancellation, 429, 5xx, and bad JSON.
		var httpErr *providerHTTPError
		if !errors.As(err, &httpErr) || (httpErr.statusCode != http.StatusForbidden && httpErr.statusCode != http.StatusNotFound) {
			return nil, wrapError(ErrProvider, "could not fetch GitHub emails", err)
		}
	} else {
		email, verified = ResolveGitHubEmail(emails)
	}
	// Fallback to /user email ONLY as unverified if /user/emails returned nothing or lacked scope.
	if email == "" {
		if fallback := nonEmptyMapString(raw, "email"); fallback != "" {
			email = fallback
			verified = false
		}
	}

	return &Profile{
		Provider:       ProviderGitHub,
		ProviderUserID: id,
		Name:           name,
		Nickname:       login,
		Email:          email,
		EmailVerified:  verified,
		AvatarURL:      avatar,
		Raw:            raw,
	}, nil
}

// ResolveGitHubEmail selects the best email from GitHub's /user/emails array:
//  1. primary + verified
//  2. any verified
//  3. primary unverified (verified=false)
//  4. first non-empty email (verified=false)
func ResolveGitHubEmail(entries []map[string]any) (string, bool) {
	var anyVerified string
	var primaryUnverified string
	var firstUnverified string

	for _, entry := range entries {
		addr := nonEmptyMapString(entry, "email")
		if addr == "" {
			continue
		}
		isPrimary, _ := entry["primary"].(bool)
		isVerified, _ := entry["verified"].(bool)

		if isPrimary && isVerified {
			return addr, true
		}
		if isVerified && anyVerified == "" {
			anyVerified = addr
		}
		if isPrimary && primaryUnverified == "" {
			primaryUnverified = addr
		}
		if firstUnverified == "" {
			firstUnverified = addr
		}
	}
	if anyVerified != "" {
		return anyVerified, true
	}
	if primaryUnverified != "" {
		return primaryUnverified, false
	}
	return firstUnverified, false
}

func fetchGoogleProfile(ctx context.Context, client *http.Client, accessToken, userURL string) (*Profile, error) {
	raw, err := getJSONObject(ctx, client, userURL, accessToken)
	if err != nil {
		return nil, wrapError(ErrProvider, "could not fetch Google profile", err)
	}
	return ParseGoogleProfile(raw)
}

// ParseGoogleProfile parses a Google OpenID Connect userinfo JSON object.
func ParseGoogleProfile(raw map[string]any) (*Profile, error) {
	if raw == nil {
		return nil, wrapError(ErrProvider, "Google profile response is not a JSON object", nil)
	}
	id := nonEmptyMapString(raw, "sub")
	if id == "" {
		var err error
		id, err = requiredProfileID(raw, "Google")
		if err != nil {
			return nil, err
		}
	}
	email := nonEmptyMapString(raw, "email")
	emailVerified, _ := raw["email_verified"].(bool)
	if email == "" {
		emailVerified = false
	}
	return &Profile{
		Provider:       ProviderGoogle,
		ProviderUserID: id,
		Name:           nonEmptyMapString(raw, "name"),
		Email:          email,
		EmailVerified:  emailVerified,
		AvatarURL:      nonEmptyMapString(raw, "picture"),
		Raw:            raw,
	}, nil
}

// ParseDiscordProfile parses Discord's /users/@me JSON object with safe CDN avatar validation.
func ParseDiscordProfile(raw map[string]any) (*Profile, error) {
	if raw == nil {
		return nil, wrapError(ErrProvider, "Discord profile response is not a JSON object", nil)
	}
	id, err := requiredProfileID(raw, "Discord")
	if err != nil {
		return nil, err
	}
	username := nonEmptyMapString(raw, "username")
	name := nonEmptyMapString(raw, "global_name")
	if name == "" {
		name = username
	}
	email := nonEmptyMapString(raw, "email")
	verified, _ := raw["verified"].(bool)
	if email == "" {
		verified = false
	}
	var avatar string
	if hash := nonEmptyMapString(raw, "avatar"); hash != "" && isSafeCDNSegment(id) && isSafeCDNSegment(hash) {
		ext := "png"
		if strings.HasPrefix(hash, "a_") {
			ext = "gif"
		}
		avatar = fmt.Sprintf("https://cdn.discordapp.com/avatars/%s/%s.%s", id, hash, ext)
	}
	return &Profile{
		Provider:       ProviderDiscord,
		ProviderUserID: id,
		Name:           name,
		Nickname:       username,
		Email:          email,
		EmailVerified:  verified,
		AvatarURL:      avatar,
		Raw:            raw,
	}, nil
}

// ParseGitLabProfile parses GitLab's /api/v4/user JSON object.
func ParseGitLabProfile(raw map[string]any) (*Profile, error) {
	if raw == nil {
		return nil, wrapError(ErrProvider, "GitLab profile response is not a JSON object", nil)
	}
	id, err := requiredProfileID(raw, "GitLab")
	if err != nil {
		return nil, err
	}
	email := nonEmptyMapString(raw, "email")
	confirmed := nonEmptyMapString(raw, "confirmed_at") != ""
	if email == "" {
		confirmed = false
	}
	return &Profile{
		Provider:       ProviderGitLab,
		ProviderUserID: id,
		Name:           nonEmptyMapString(raw, "name"),
		Nickname:       nonEmptyMapString(raw, "username"),
		Email:          email,
		EmailVerified:  confirmed,
		AvatarURL:      nonEmptyMapString(raw, "avatar_url"),
		Raw:            raw,
	}, nil
}

// ParseLinearProfile parses Linear's GraphQL viewer response. Fails closed on GraphQL errors
// and marks email unverified because Linear's viewer query has no verification flag.
func ParseLinearProfile(raw map[string]any) (*Profile, error) {
	if raw == nil {
		return nil, wrapError(ErrProvider, "Linear GraphQL response is not a JSON object", nil)
	}
	if errs, ok := raw["errors"].([]any); ok && len(errs) > 0 {
		return nil, wrapError(ErrProvider, "Linear GraphQL response returned errors", nil)
	}
	data, ok := raw["data"].(map[string]any)
	if !ok {
		return nil, wrapError(ErrProvider, "Linear GraphQL response has no data.viewer", nil)
	}
	viewer, ok := data["viewer"].(map[string]any)
	if !ok {
		return nil, wrapError(ErrProvider, "Linear GraphQL response has no data.viewer", nil)
	}
	id, err := requiredProfileID(viewer, "Linear")
	if err != nil {
		return nil, err
	}
	displayName := nonEmptyMapString(viewer, "displayName")
	name := nonEmptyMapString(viewer, "name")
	if name == "" {
		name = displayName
	}
	return &Profile{
		Provider:       ProviderLinear,
		ProviderUserID: id,
		Name:           name,
		Nickname:       displayName,
		Email:          nonEmptyMapString(viewer, "email"),
		EmailVerified:  false, // Linear viewer query does not expose email verification.
		AvatarURL:      nonEmptyMapString(viewer, "avatarUrl"),
		Raw:            raw,
	}, nil
}

// ParseXProfile parses X (Twitter) OAuth2 v2 /2/users/me response.
func ParseXProfile(raw map[string]any) (*Profile, error) {
	if raw == nil {
		return nil, wrapError(ErrProvider, "X profile response is not a JSON object", nil)
	}
	data, ok := raw["data"].(map[string]any)
	if !ok {
		return nil, wrapError(ErrProvider, "X profile response has no data object", nil)
	}
	id, err := requiredProfileID(data, "X")
	if err != nil {
		return nil, err
	}
	return &Profile{
		Provider:       ProviderX,
		ProviderUserID: id,
		Name:           nonEmptyMapString(data, "name"),
		Nickname:       nonEmptyMapString(data, "username"),
		Email:          "",
		EmailVerified:  false,
		AvatarURL:      nonEmptyMapString(data, "profile_image_url"),
		Raw:            raw,
	}, nil
}

func requiredProfileID(m map[string]any, provider string) (string, error) {
	val, exists := m["id"]
	if !exists || val == nil {
		return "", wrapError(ErrProvider, fmt.Sprintf("%s profile has no id", provider), nil)
	}
	switch v := val.(type) {
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return "", wrapError(ErrProvider, fmt.Sprintf("%s profile has no id", provider), nil)
		}
		return trimmed, nil
	case json.Number:
		s := strings.TrimSpace(v.String())
		if u, err := strconv.ParseUint(s, 10, 64); err == nil {
			return strconv.FormatUint(u, 10), nil
		}
		return "", wrapError(ErrProvider, fmt.Sprintf("%s profile id must be a non-negative integer or string", provider), nil)
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || math.Trunc(v) != v {
			return "", wrapError(ErrProvider, fmt.Sprintf("%s profile id must be a non-negative integer or string", provider), nil)
		}
		return strconv.FormatUint(uint64(v), 10), nil
	case int64:
		if v < 0 {
			return "", wrapError(ErrProvider, fmt.Sprintf("%s profile id must be a non-negative integer or string", provider), nil)
		}
		return strconv.FormatInt(v, 10), nil
	case uint64:
		return strconv.FormatUint(v, 10), nil
	default:
		return "", wrapError(ErrProvider, fmt.Sprintf("%s profile has invalid id type", provider), nil)
	}
}

func nonEmptyMapString(m map[string]any, key string) string {
	v, ok := m[key].(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(v)
}

func isSafeCDNSegment(segment string) bool {
	if len(segment) == 0 || len(segment) > 128 {
		return false
	}
	for i := 0; i < len(segment); i++ {
		b := segment[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-' {
			continue
		}
		return false
	}
	return true
}

func getJSONObject(ctx context.Context, client *http.Client, targetURL, accessToken string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "laravel-go-socialite")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxProviderResponseBytes {
		return nil, fmt.Errorf("provider response exceeded %d bytes", maxProviderResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &providerHTTPError{statusCode: resp.StatusCode}
	}

	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func getJSONArrayPage(ctx context.Context, client *http.Client, targetURL, accessToken string) ([]map[string]any, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "laravel-go-socialite")

	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderResponseBytes+1))
	if err != nil {
		return nil, "", err
	}
	if len(body) > maxProviderResponseBytes {
		return nil, "", fmt.Errorf("provider response exceeded %d bytes", maxProviderResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", &providerHTTPError{statusCode: resp.StatusCode}
	}

	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var out []map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil, "", err
	}
	return out, parseNextLinkURL(resp.Header.Values("Link")), nil
}

func fetchGitHubEmails(ctx context.Context, client *http.Client, emailsURL, accessToken string) ([]map[string]any, error) {
	baseParsed, err := url.Parse(emailsURL)
	if err != nil {
		return nil, err
	}

	var all []map[string]any
	visited := make(map[string]struct{}, maxGitHubEmailPages)
	nextURL := emailsURL

	for page := 0; page < maxGitHubEmailPages && nextURL != ""; page++ {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		if _, seen := visited[nextURL]; seen {
			break
		}
		visited[nextURL] = struct{}{}

		entries, rawNext, err := getJSONArrayPage(ctx, client, nextURL, accessToken)
		if err != nil {
			return nil, err
		}
		all = append(all, entries...)

		// Early stop as soon as we see a primary+verified address (highest priority).
		if hasPrimaryVerifiedGitHubEmail(entries) {
			break
		}

		if rawNext == "" {
			break
		}
		resolved, err := baseParsed.Parse(rawNext)
		if err != nil {
			break
		}
		// Never forward the access token to a different scheme or host.
		if !strings.EqualFold(resolved.Scheme, baseParsed.Scheme) || !strings.EqualFold(resolved.Host, baseParsed.Host) {
			break
		}
		nextURL = resolved.String()
	}

	return all, nil
}

func hasPrimaryVerifiedGitHubEmail(entries []map[string]any) bool {
	for _, entry := range entries {
		if nonEmptyMapString(entry, "email") == "" {
			continue
		}
		isPrimary, _ := entry["primary"].(bool)
		isVerified, _ := entry["verified"].(bool)
		if isPrimary && isVerified {
			return true
		}
	}
	return false
}

func parseNextLinkURL(linkHeaders []string) string {
	for _, header := range linkHeaders {
		for _, part := range strings.Split(header, ",") {
			part = strings.TrimSpace(part)
			if !strings.HasPrefix(part, "<") {
				continue
			}
			end := strings.IndexByte(part, '>')
			if end <= 1 {
				continue
			}
			rawURL := strings.TrimSpace(part[1:end])
			params := strings.Split(part[end+1:], ";")
			for _, param := range params {
				k, v, ok := strings.Cut(strings.TrimSpace(param), "=")
				if !ok || !strings.EqualFold(strings.TrimSpace(k), "rel") {
					continue
				}
				v = strings.Trim(strings.TrimSpace(v), `"`)
				for _, rel := range strings.Fields(v) {
					if strings.EqualFold(rel, "next") {
						return rawURL
					}
				}
			}
		}
	}
	return ""
}

func postJSONObject(ctx context.Context, client *http.Client, targetURL, accessToken string, payload any) (map[string]any, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(encoded))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "laravel-go-socialite")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxProviderResponseBytes {
		return nil, fmt.Errorf("provider response exceeded %d bytes", maxProviderResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &providerHTTPError{statusCode: resp.StatusCode}
	}

	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func exchangeOAuthCode(
	ctx context.Context,
	client *http.Client,
	spec ProviderSpec,
	creds ProviderCredentials,
	code string,
	codeVerifier string,
	redirectURI string,
	nowUnix int64,
) (*Token, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	if redirectURI != "" {
		form.Set("redirect_uri", redirectURI)
	}
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}
	useBasic := spec.UseBasicAuthForToken && creds.ClientSecret != ""
	if !useBasic {
		form.Set("client_id", creds.ClientID)
		if creds.ClientSecret != "" {
			form.Set("client_secret", creds.ClientSecret)
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, spec.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, wrapError(ErrTokenExchange, "", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "laravel-go-socialite")
	if useBasic {
		// RFC 6749 §2.3.1: client_id and client_secret must be form-URL-encoded before Basic auth.
		req.SetBasicAuth(url.QueryEscape(creds.ClientID), url.QueryEscape(creds.ClientSecret))
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, wrapError(ErrTokenExchange, "upstream request failed", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderResponseBytes+1))
	if err != nil {
		return nil, wrapError(ErrTokenExchange, "failed reading response", err)
	}
	if len(body) > maxProviderResponseBytes {
		return nil, wrapError(ErrTokenExchange, "response too large", nil)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, wrapError(ErrTokenExchange, fmt.Sprintf("HTTP %d", resp.StatusCode), nil)
	}

	var raw struct {
		AccessToken  string     `json:"access_token"`
		RefreshToken string     `json:"refresh_token"`
		TokenType    string     `json:"token_type"`
		Scope        oauthScope `json:"scope"`
		ExpiresIn    int64      `json:"expires_in"`
		IDToken      string     `json:"id_token"`
		Error        string     `json:"error"`
	}

	trimmedBody := bytes.TrimSpace(body)
	if len(trimmedBody) > 0 && trimmedBody[0] == '{' {
		if err := json.Unmarshal(trimmedBody, &raw); err != nil {
			return nil, wrapError(ErrTokenExchange, "invalid token response", err)
		}
	} else {
		// GitHub can occasionally return form-encoded responses if Accept is ignored.
		vals, parseErr := url.ParseQuery(string(trimmedBody))
		if parseErr != nil || (vals.Get("access_token") == "" && vals.Get("error") == "") {
			return nil, wrapError(ErrTokenExchange, "invalid token response", parseErr)
		}
		raw.AccessToken = vals.Get("access_token")
		raw.RefreshToken = vals.Get("refresh_token")
		raw.TokenType = vals.Get("token_type")
		raw.Scope = oauthScope(vals.Get("scope"))
		if exp, e := strconv.ParseInt(vals.Get("expires_in"), 10, 64); e == nil {
			raw.ExpiresIn = exp
		}
		raw.Error = vals.Get("error")
	}

	if raw.Error != "" {
		return nil, wrapError(ErrTokenExchange, raw.Error, nil)
	}
	if strings.TrimSpace(raw.AccessToken) == "" {
		return nil, wrapError(ErrTokenExchange, "missing access_token", nil)
	}

	tok := &Token{
		AccessToken:  raw.AccessToken,
		RefreshToken: raw.RefreshToken,
		TokenType:    raw.TokenType,
		Scope:        string(raw.Scope),
		ExpiresIn:    raw.ExpiresIn,
		IDToken:      raw.IDToken,
	}
	if raw.ExpiresIn > 0 {
		exp := nowUnix + raw.ExpiresIn
		tok.ExpiresAt = &exp
	}
	return tok, nil
}

type oauthScope string

func (s *oauthScope) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*s = ""
		return nil
	}
	if trimmed[0] == '"' {
		var str string
		if err := json.Unmarshal(trimmed, &str); err != nil {
			return err
		}
		*s = oauthScope(str)
		return nil
	}
	if trimmed[0] == '[' {
		var list []string
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return err
		}
		parts := make([]string, 0, len(list))
		for _, item := range list {
			if item = strings.TrimSpace(item); item != "" {
				parts = append(parts, item)
			}
		}
		*s = oauthScope(strings.Join(parts, " "))
		return nil
	}
	return fmt.Errorf("oauth scope must be a string or string array")
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
