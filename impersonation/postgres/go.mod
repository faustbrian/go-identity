module github.com/faustbrian/go-identity/impersonation/postgres

go 1.27.0

require (
	github.com/faustbrian/go-audit v1.0.0
	github.com/faustbrian/go-audit/postgres v1.0.2-0.20261015062502-d62df280d85e
	github.com/faustbrian/go-authentication/v2 v2.1.0
	github.com/faustbrian/go-authorization/v3 v3.1.0
	github.com/faustbrian/go-clock v1.2.1
	github.com/faustbrian/go-identity v0.0.0-20261221085729-6bfcd49173e0
	github.com/faustbrian/go-identity/impersonation v0.0.0-20261128155843-60caf4fd75ab
	github.com/faustbrian/go-identity/mfa/postgres v0.0.0-20261130090601-1f3708a884d5
	github.com/faustbrian/go-identity/postgres v0.0.0-20261221101331-e4ac5ac94cf4
	github.com/faustbrian/go-identity/risk v0.0.0-20261124125401-3845f97fe8aa
	github.com/faustbrian/go-identity/risk/postgres v0.0.0-20261124125758-d8bd5f7b074a
	github.com/faustbrian/go-identity/session v0.0.0-20261220073837-51a21f851e5c
	github.com/faustbrian/go-identity/session/postgres v0.0.0-20261130092459-aa8fd86bee9a
	github.com/faustbrian/go-migrations/v3 v3.1.1-0.20261015110643-ca105f265cfc
	github.com/faustbrian/go-postgres v1.1.1-0.20260912090843-61261695bcc7
	github.com/faustbrian/go-secret-envelope/v2 v2.0.2
	github.com/faustbrian/go-transactional-outbox/postgres/identity v0.0.0-20261015064732-3aaa84f79f74
	github.com/faustbrian/go-transactional-outbox/v2 v2.1.2
	github.com/jackc/pgx/v5 v5.11.0
)

require (
	github.com/faustbrian/go-authentication/v3 v3.0.1-0.20261130081348-ffad6255d76c // indirect
	github.com/faustbrian/go-capability/v2 v2.1.0 // indirect
	github.com/faustbrian/go-identity/delivery v0.0.0-20261220073612-ec0e8a0fe838 // indirect
	github.com/faustbrian/go-identity/delivery/postgres v0.0.0-20261015104034-f16881100907 // indirect
	github.com/faustbrian/go-identity/mfa v0.0.0-20261130085915-d1669a70052b // indirect
	github.com/faustbrian/go-migrations/v2 v2.0.0 // indirect
	github.com/faustbrian/go-password/v2 v2.1.0 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.2 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/net v0.62.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)
