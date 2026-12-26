module github.com/faustbrian/go-identity/reference

go 1.27.0

require (
	filippo.io/age v1.4.0
	github.com/coreos/go-oidc/v3 v3.21.0
	github.com/faustbrian/go-audit v1.0.0
	github.com/faustbrian/go-audit/postgres v1.1.1-0.20261226090710-1d00eaa882fc
	github.com/faustbrian/go-authentication/oidc/v2 v2.0.1-0.20261221060315-613b912c7732
	github.com/faustbrian/go-authentication/v2 v2.1.0
	github.com/faustbrian/go-authentication/v3 v3.0.1-0.20261130081348-ffad6255d76c
	github.com/faustbrian/go-authorization/v3 v3.1.0
	github.com/faustbrian/go-authorization/v4 v4.0.1-0.20261129161619-ccea0014f4c4
	github.com/faustbrian/go-authorization/v5 v5.2.0
	github.com/faustbrian/go-cache/v4 v4.3.2-0.20261217040109-1511de1fda0a
	github.com/faustbrian/go-capability/postgres/identity v0.0.0-20261224102629-efcd66b6a601
	github.com/faustbrian/go-capability/v2 v2.1.1-0.20261220090830-f3d12263605d
	github.com/faustbrian/go-clock v1.2.2-0.20261224190513-46845b8840a5
	github.com/faustbrian/go-http-client/v2 v2.1.0
	github.com/faustbrian/go-identifier/v2 v2.1.0
	github.com/faustbrian/go-identity v0.0.0-20261226063747-5ed9b69bf503
	github.com/faustbrian/go-identity/anonymous v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/anonymous/postgres v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/apikey v0.0.0-20261221110501-9366c84d55e5
	github.com/faustbrian/go-identity/apikey/postgres v0.0.0-20261225122932-2a96c6700389
	github.com/faustbrian/go-identity/apikey/valkey v0.0.0-20261225122932-2a96c6700389
	github.com/faustbrian/go-identity/delivery v0.0.0-20261223020525-9dd5ec3f3fc6
	github.com/faustbrian/go-identity/delivery/postgres v0.0.0-20261226041129-3e79ed088089
	github.com/faustbrian/go-identity/email v0.0.0-20261226050740-f7fc6a392ddb
	github.com/faustbrian/go-identity/http v0.0.0-20261224141529-7d1e472c7325
	github.com/faustbrian/go-identity/http/anonymous v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/http/apikey v0.0.0-20261221072841-fcc48f1460a7
	github.com/faustbrian/go-identity/http/authorization v0.0.0-20261223181503-aa88209e7dec
	github.com/faustbrian/go-identity/http/email v0.0.0-20261222155206-7bda0e5a7f1b
	github.com/faustbrian/go-identity/http/impersonation v0.0.0-20261220052738-bbbd61764745
	github.com/faustbrian/go-identity/http/magiclink v0.0.0-20261224162608-ab743e35a1ed
	github.com/faustbrian/go-identity/http/mfa v0.0.0-20261226014744-86d37cd250da
	github.com/faustbrian/go-identity/http/oauth v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/http/oauthserver v0.0.0-20261223231548-2b94f4053ec8
	github.com/faustbrian/go-identity/http/organization v0.0.0-20261224100044-494ba2f72835
	github.com/faustbrian/go-identity/http/otp v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/http/passkey v0.0.0-20261223104506-e464e6b1ae26
	github.com/faustbrian/go-identity/http/password v0.0.0-20261226051228-8a586fd4452c
	github.com/faustbrian/go-identity/http/phone v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/http/platform v0.0.0-20261226011125-8a7b34ca84a5
	github.com/faustbrian/go-identity/http/scim v0.0.0-20261221111812-68a17b70e416
	github.com/faustbrian/go-identity/http/session v0.0.0-20261224092253-c7788004b410
	github.com/faustbrian/go-identity/http/sso v0.0.0-20261224100241-bb99dc65e811
	github.com/faustbrian/go-identity/i18n v0.0.0-20261224190556-bb0ddb4d431c
	github.com/faustbrian/go-identity/identitytest v0.0.0-20261224162049-43ee8e851e74
	github.com/faustbrian/go-identity/impersonation v0.0.0-20261130022610-bd61ce6a057a
	github.com/faustbrian/go-identity/impersonation/postgres v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/magiclink v0.0.0-20261224151401-e513a0198aaa
	github.com/faustbrian/go-identity/magiclink/postgres v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/mfa v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/mfa/postgres v0.0.0-20261226023320-1f88cafedd07
	github.com/faustbrian/go-identity/oauth v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/oauth/onetap v0.0.0-20261220074124-181bb82df2ca
	github.com/faustbrian/go-identity/oauth/postgres v0.0.0-20261226023519-d5604bb749d3
	github.com/faustbrian/go-identity/oauth/providers v0.0.0-20261213150137-541ccc9fdf83
	github.com/faustbrian/go-identity/oauth/proxy v0.0.0-20261225215013-5c7a179770e6
	github.com/faustbrian/go-identity/otp v0.0.0-20261225151629-7218e46f6afb
	github.com/faustbrian/go-identity/otp/postgres v0.0.0-20261226091301-cc9fb9dd5ee7
	github.com/faustbrian/go-identity/password v0.0.0-20261224102217-b9a88a175a41
	github.com/faustbrian/go-identity/password/postgres v0.0.0-20261226092826-0a5a4bcda635
	github.com/faustbrian/go-identity/phone v0.0.0-20261215105204-5b64343a298d
	github.com/faustbrian/go-identity/postgres v0.0.0-20261226091209-532567b587ff
	github.com/faustbrian/go-identity/risk v0.0.0-20261226075003-e8684595f237
	github.com/faustbrian/go-identity/risk/captcha v0.0.0-20261018051421-b43abdfb9848
	github.com/faustbrian/go-identity/risk/captcha/captchafox v0.0.0-20261220115823-f07582fac86e
	github.com/faustbrian/go-identity/risk/captcha/hcaptcha v0.0.0-20261220115823-f07582fac86e
	github.com/faustbrian/go-identity/risk/captcha/recaptcha v0.0.0-20261220103101-364606dcfc9d
	github.com/faustbrian/go-identity/risk/captcha/turnstile v0.0.0-20261220115823-f07582fac86e
	github.com/faustbrian/go-identity/risk/hibp v0.0.0-20261220125905-9086081bdc48
	github.com/faustbrian/go-identity/risk/postgres v0.0.0-20261226092605-40286d8c9e23
	github.com/faustbrian/go-identity/risk/valkey v0.0.0-20261226075003-e8684595f237
	github.com/faustbrian/go-identity/session v0.0.0-20261226062455-528f6ed3fbc6
	github.com/faustbrian/go-identity/session/postgres v0.0.0-20261226062555-ce0118ba2af9
	github.com/faustbrian/go-identity/session/valkey v0.0.0-20261225122932-2a96c6700389
	github.com/faustbrian/go-identity/username v0.0.0-20261220062139-e8b912bba3be
	github.com/faustbrian/go-migrations/v3 v3.2.2
	github.com/faustbrian/go-oauth-server v0.0.0-20261226031048-3e4c622324b4
	github.com/faustbrian/go-oauth-server/device v0.0.0-20261226031048-3e4c622324b4
	github.com/faustbrian/go-oauth-server/oidc v0.0.0-20261226031048-3e4c622324b4
	github.com/faustbrian/go-oauth-server/postgres v0.0.0-20261226034821-41fb5ae59fa2
	github.com/faustbrian/go-openapi/v2 v2.1.0
	github.com/faustbrian/go-organization v0.0.0-20261226040531-67e3dbab8387
	github.com/faustbrian/go-organization/postgres v0.0.0-20261226040531-67e3dbab8387
	github.com/faustbrian/go-passkey v0.0.0-20261222174954-a922af290bf5
	github.com/faustbrian/go-passkey/postgres v0.0.0-20261224135622-d6e0dd5294b8
	github.com/faustbrian/go-password/v2 v2.1.0
	github.com/faustbrian/go-postgres v1.1.1-0.20260912090843-61261695bcc7
	github.com/faustbrian/go-rate-limit/v2 v2.1.0
	github.com/faustbrian/go-scim v0.0.0-20261221065145-0c3f0804d6d9
	github.com/faustbrian/go-scim/organization v0.0.0-20261220063108-be418ef769e3
	github.com/faustbrian/go-scim/postgres v0.0.0-20261226041200-c71f650a89b3
	github.com/faustbrian/go-secret-envelope/v2 v2.0.3
	github.com/faustbrian/go-sso v0.0.0-20261224095954-653e8b7b218a
	github.com/faustbrian/go-sso/domain-verification v0.0.0-20261114033730-562e61a62734
	github.com/faustbrian/go-sso/oauth2 v0.0.0-20261221070703-4151171568de
	github.com/faustbrian/go-sso/oidc v0.0.0-20261220131601-d540d4a319de
	github.com/faustbrian/go-sso/postgres v0.0.0-20261226011038-7717893129af
	github.com/faustbrian/go-sso/saml v0.0.0-20261224045417-6eaa2c5f18ae
	github.com/faustbrian/go-transactional-outbox/postgres/identity v0.0.0-20261224015742-4e726763b80c
	github.com/faustbrian/go-transactional-outbox/v2 v2.1.2
	github.com/faustbrian/go-webauthn v0.0.0-20261224020111-30dd2091acfc
	github.com/faustbrian/go-webauthn/postgres v0.0.0-20261224020111-30dd2091acfc
	github.com/go-jose/go-jose/v4 v4.1.9
	github.com/jackc/pgx/v5 v5.13.0
	github.com/knroy/go-xml/v2 v2.3.1
	github.com/miekg/dns v1.1.73
	github.com/valkey-io/valkey-go v1.0.80
	golang.org/x/oauth2 v0.38.0
	golang.org/x/sys v0.51.0
)

require (
	filippo.io/hpke v0.4.0 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/dlclark/regexp2/v2 v2.14.0 // indirect
	github.com/faustbrian/go-authentication v1.2.2 // indirect
	github.com/faustbrian/go-authentication/oidc v1.1.0 // indirect
	github.com/faustbrian/go-circuit-breaker v1.1.0 // indirect
	github.com/faustbrian/go-http-middleware/v2 v2.1.1 // indirect
	github.com/faustbrian/go-identifier/v3 v3.0.0 // indirect
	github.com/faustbrian/go-json-schema/v2 v2.0.2 // indirect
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
	go.uber.org/goleak v1.3.0 // indirect
	go.uber.org/multierr v1.11.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
