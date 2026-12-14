module github.com/faustbrian/go-identity/risk/valkey

go 1.27.0

require (
	github.com/faustbrian/go-identity/risk v0.0.0-20261214023359-1d65bd58147e
	// Test-only Lua 5.1 execution; native Valkey remains the production runtime.
	github.com/yuin/gopher-lua v1.1.2
)

require (
	github.com/faustbrian/go-audit v1.0.0 // indirect
	github.com/faustbrian/go-authentication/v2 v2.1.0 // indirect
	github.com/faustbrian/go-authentication/v3 v3.0.1-0.20261130081348-ffad6255d76c // indirect
	github.com/faustbrian/go-authorization/v3 v3.1.0 // indirect
	github.com/faustbrian/go-capability/v2 v2.1.0 // indirect
	github.com/faustbrian/go-clock v1.2.1 // indirect
	github.com/faustbrian/go-identity v0.0.0-20261214020623-6dd2a7cfe758 // indirect
	github.com/faustbrian/go-password/v2 v2.1.0 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)
