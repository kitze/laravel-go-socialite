package socialite

import (
	"errors"
	"fmt"
	"net/http"
)

// Sentinel errors returned by Socialite operations. Each wraps an HTTP status code
// so Laravel handlers can pass them directly to web.Fail(err).
var (
	ErrInvalidInput                = &Error{Status: http.StatusUnprocessableEntity, Code: "invalid_input", Message: "invalid social account input"}
	ErrInvalidConfig               = &Error{Status: http.StatusInternalServerError, Code: "invalid_config", Message: "invalid socialite configuration"}
	ErrProviderNotFound            = &Error{Status: http.StatusNotFound, Code: "provider_not_found", Message: "OAuth provider is not registered"}
	ErrProviderNotConfigured       = &Error{Status: http.StatusNotFound, Code: "provider_not_configured", Message: "OAuth provider credentials are not configured"}
	ErrAccessDenied                = &Error{Status: http.StatusForbidden, Code: "access_denied", Message: "OAuth authorization was denied or canceled"}
	ErrInvalidState                = &Error{Status: http.StatusForbidden, Code: "invalid_state", Message: "OAuth state cookie is missing, invalid, or expired"}
	ErrMissingCode                 = &Error{Status: http.StatusBadRequest, Code: "missing_code", Message: "OAuth authorization code is missing"}
	ErrTokenExchange               = &Error{Status: http.StatusBadGateway, Code: "token_exchange_failed", Message: "OAuth token exchange failed"}
	ErrProvider                    = &Error{Status: http.StatusBadGateway, Code: "provider_error", Message: "OAuth provider request failed"}
	ErrAlreadyLinkedToAnotherUser  = &Error{Status: http.StatusConflict, Code: "already_linked_to_another_user", Message: "this social account is already linked to another user"}
	ErrProviderAlreadyLinked       = &Error{Status: http.StatusConflict, Code: "provider_already_linked", Message: "this user already has a linked account for this provider"}
	ErrEmailRequiresManualLink     = &Error{Status: http.StatusConflict, Code: "email_requires_manual_link", Message: "an account with this email already exists and requires manual linking after sign-in"}
	ErrRegistrationDisabled        = &Error{Status: http.StatusForbidden, Code: "registration_disabled", Message: "new account registration via social login is disabled"}
	ErrCannotUnlinkLastAuthMethod  = &Error{Status: http.StatusUnprocessableEntity, Code: "cannot_unlink_last_auth_method", Message: "cannot unlink the last remaining sign-in method when no other authentication method is available"}
	ErrNotFound                    = &Error{Status: http.StatusNotFound, Code: "not_found", Message: "social account link not found"}
	ErrEncryption                  = &Error{Status: http.StatusInternalServerError, Code: "encryption_failed", Message: "token encryption or decryption failed"}
	ErrCallback                    = &Error{Status: http.StatusInternalServerError, Code: "callback_failed", Message: "social login callback failed"}
	ErrStorage                     = &Error{Status: http.StatusInternalServerError, Code: "storage_error", Message: "social account storage operation failed"}
)

// Error is a structured Socialite error with an HTTP status code for Laravel's error handler.
type Error struct {
	Status  int
	Code    string
	Message string
	Err     error
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return http.StatusText(e.Status)
}

// StatusCode returns the HTTP status code for Laravel's web error renderer.
func (e *Error) StatusCode() int {
	if e.Status > 0 {
		return e.Status
	}
	return http.StatusInternalServerError
}

func (e *Error) Unwrap() error {
	return e.Err
}

// Is allows errors.Is comparisons against package sentinel *Error values by Code.
func (e *Error) Is(target error) bool {
	var other *Error
	if errors.As(target, &other) {
		return e.Code != "" && e.Code == other.Code
	}
	return false
}

func wrapError(base *Error, detail string, cause error) *Error {
	msg := base.Message
	if detail != "" {
		msg = fmt.Sprintf("%s: %s", base.Message, detail)
	}
	return &Error{
		Status:  base.Status,
		Code:    base.Code,
		Message: msg,
		Err:     cause,
	}
}

func redactedError(base *Error, cause error) *Error {
	return &Error{
		Status:  base.Status,
		Code:    base.Code,
		Message: base.Message,
		Err:     cause,
	}
}
