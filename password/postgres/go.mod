module github.com/faustbrian/go-identity/password/postgres

go 1.27.0

require (
	github.com/faustbrian/go-audit v1.0.0
	github.com/faustbrian/go-audit/postgres v1.1.1-0.20261224091426-aac05399b81f
	github.com/faustbrian/go-authentication/v2 v2.1.0
	github.com/faustbrian/go-authentication/v3 v3.0.1-0.20261130081348-ffad6255d76c
	github.com/faustbrian/go-authorization/v3 v3.1.0
	github.com/faustbrian/go-capability/postgres/identity v0.0.0-20261222034754-8f51b5da9135
	github.com/faustbrian/go-capability/v2 v2.1.1-0.20261220064427-add80efc27d3
	github.com/faustbrian/go-clock v1.2.1
	github.com/faustbrian/go-identifier/v2 v2.1.0
	github.com/faustbrian/go-identity v0.0.0-20261226063747-5ed9b69bf503
	github.com/faustbrian/go-identity/delivery v0.0.0-20261223020525-9dd5ec3f3fc6
	github.com/faustbrian/go-identity/delivery/postgres v0.0.0-20261214020623-6dd2a7cfe758
	github.com/faustbrian/go-identity/email v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/http v0.0.0-20261019082356-e97faf1a4604
	github.com/faustbrian/go-identity/http/email v0.0.0-20261130095311-3747b08ccf1d
	github.com/faustbrian/go-identity/http/password v0.0.0-20261212071913-c71d8782cc7a
	github.com/faustbrian/go-identity/i18n v0.0.0-20261205082907-133b39edc2dd
	github.com/faustbrian/go-identity/mfa v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/mfa/postgres v0.0.0-20261227114754-6e649fbc9271
	github.com/faustbrian/go-identity/otp v0.0.0-20261225151540-727180db2055
	github.com/faustbrian/go-identity/otp/postgres v0.0.0-20261226061756-8c2b879e4593
	github.com/faustbrian/go-identity/password v0.0.0-20261224102124-005d42d2f148
	github.com/faustbrian/go-identity/phone v0.0.0-20261215105204-5b64343a298d
	github.com/faustbrian/go-identity/postgres v0.0.0-20261227022629-c5b0b855d69b
	github.com/faustbrian/go-identity/risk v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/risk/postgres v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/session v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/session/postgres v0.0.0-20261226051053-942658f14776
	github.com/faustbrian/go-identity/username v0.0.0-20261220062139-e8b912bba3be
	github.com/faustbrian/go-migrations/v3 v3.2.2
	github.com/faustbrian/go-openapi/v2 v2.0.3-0.20261015044355-77bfaaffc820
	github.com/faustbrian/go-password/v2 v2.1.0
	github.com/faustbrian/go-postgres v1.1.1-0.20260912090843-61261695bcc7
	github.com/faustbrian/go-rate-limit/v2 v2.0.1-0.20261015090634-0ebce3975fe1
	github.com/faustbrian/go-secret-envelope/v2 v2.0.3
	github.com/faustbrian/go-transactional-outbox/postgres/identity v0.0.0-20261224015742-4e726763b80c
	github.com/faustbrian/go-transactional-outbox/v2 v2.1.2
	github.com/faustbrian/go-webauthn v0.0.0-20261222070629-4d49dd76443b
	github.com/faustbrian/go-webauthn/postgres v0.0.0-20261222070629-4d49dd76443b
	github.com/jackc/pgx/v5 v5.13.0
	go.uber.org/goleak v1.3.0
)

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/dlclark/regexp2/v2 v2.8.2 // indirect
	github.com/faustbrian/go-authorization/v5 v5.2.0 // indirect
	github.com/faustbrian/go-circuit-breaker v1.0.1 // indirect
	github.com/faustbrian/go-http-client/v2 v2.1.0 // indirect
	github.com/faustbrian/go-http-middleware/v2 v2.0.2-0.20261014105810-969bbbf00668 // indirect
	github.com/faustbrian/go-identity/risk/hibp v0.0.0-20261220125905-9086081bdc48 // indirect
	github.com/faustbrian/go-json-schema/v2 v2.0.0 // indirect
	github.com/faustbrian/go-migrations/v2 v2.0.0 // indirect
	github.com/faustbrian/go-migrations/v5 v5.0.0 // indirect
	github.com/felixge/httpsnoop v1.1.0 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.4 // indirect
	github.com/mfridman/interpolate v0.2.0 // indirect
	github.com/nyaruka/phonenumbers/v2 v2.1.0 // indirect
	github.com/pressly/goose/v3 v3.30.2 // indirect
	go.opentelemetry.io/otel v1.48.0 // indirect
	go.opentelemetry.io/otel/metric v1.48.0 // indirect
	go.opentelemetry.io/otel/trace v1.48.0 // indirect
	go.uber.org/multierr v1.11.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/oauth2 v0.37.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
