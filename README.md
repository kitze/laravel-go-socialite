# laravel-go-socialite

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-socialite.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-socialite)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

OAuth 2.0 PKCE S256 social login drivers (GitHub, Google, Discord, GitLab, Linear, X), signed state cookies, and encrypted social account linking for Laravel for Go.

Built for [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-socialite
```

## Key Features

- Built-in OAuth 2.0 PKCE S256 drivers for GitHub (including `/user/emails` verified lookup), Google, Discord, GitLab, Linear, and X.
- HMAC-signed state/PKCE cookies protecting callbacks against CSRF and code interception.
- Database-backed `AccountStore` abstraction with verified-email linking and last-login-method unlink guards.
- AES-256-GCM token encryption (`NewAESGCMTokenCipher`) for stored OAuth access and refresh tokens.

## Quick Start

Register the package in your Laravel for Go `bootstrap/app.go`:

```go
package bootstrap

import (
	"github.com/kitze/laravel-go-socialite"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			socialite.New(),
		},
	}
}

// Retrieve inside any handler:
// oauth := socialite.From(r)
```

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
```

## License

MIT — see [LICENSE](LICENSE).
