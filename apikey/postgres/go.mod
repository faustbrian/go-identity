module github.com/faustbrian/go-identity/apikey/postgres

go 1.27.0

require (
	github.com/faustbrian/go-audit v1.0.0
	github.com/faustbrian/go-audit/postgres v1.1.1-0.20261204075819-a12500ec2186
	github.com/faustbrian/go-authentication/v2 v2.1.0
	github.com/faustbrian/go-authentication/v3 v3.0.1-0.20261130081348-ffad6255d76c
	github.com/faustbrian/go-authorization/v3 v3.1.0
	github.com/faustbrian/go-capability/postgres/identity v0.0.0-20261221073046-9763ae8bc613
	github.com/faustbrian/go-capability/v2 v2.1.1-0.20261220064427-add80efc27d3
	github.com/faustbrian/go-clock v1.2.1
	github.com/faustbrian/go-http-client/v2 v2.1.0
	github.com/faustbrian/go-identifier/v2 v2.1.0
	github.com/faustbrian/go-identity v0.0.0-20261226023519-d5604bb749d3
	github.com/faustbrian/go-identity/apikey v0.0.0-20261221110501-9366c84d55e5
	github.com/faustbrian/go-identity/apikey/valkey v0.0.0-20261114073828-edc2a6e33a3e
	github.com/faustbrian/go-identity/delivery v0.0.0-20261223020525-9dd5ec3f3fc6
	github.com/faustbrian/go-identity/delivery/postgres v0.0.0-20261214020623-6dd2a7cfe758
	github.com/faustbrian/go-identity/email v0.0.0-20261130091526-b13c306ed19c
	github.com/faustbrian/go-identity/http v0.0.0-20261213060909-eb72701bc796
	github.com/faustbrian/go-identity/http/apikey v0.0.0-20261213063822-6eaefb354c39
	github.com/faustbrian/go-identity/http/email v0.0.0-20261204101515-94eae9137e3f
	github.com/faustbrian/go-identity/http/password v0.0.0-20261212211225-9fe1bc6cecee
	github.com/faustbrian/go-identity/http/session v0.0.0-20261213061349-4f33e19ed19d
	github.com/faustbrian/go-identity/mfa/postgres v0.0.0-20261221095929-698013bf231b
	github.com/faustbrian/go-identity/otp v0.0.0-20261221042454-4ae90cfc229a
	github.com/faustbrian/go-identity/otp/postgres v0.0.0-20261221055601-a36b4891340d
	github.com/faustbrian/go-identity/password v0.0.0-20261221041238-aa903c260921
	github.com/faustbrian/go-identity/password/postgres v0.0.0-20261221095929-698013bf231b
	github.com/faustbrian/go-identity/postgres v0.0.0-20261224202722-a80653914b11
	github.com/faustbrian/go-identity/reference v0.0.0-20261213070535-5fed54e795cd
	github.com/faustbrian/go-identity/risk v0.0.0-20261220053950-42ca4fe85661
	github.com/faustbrian/go-identity/risk/hibp v0.0.0-20261129232516-f70d32512680
	github.com/faustbrian/go-identity/risk/postgres v0.0.0-20261220081444-9dec90fba9e9
	github.com/faustbrian/go-identity/session v0.0.0-20261223132638-c1d8d785fd6e
	github.com/faustbrian/go-identity/session/postgres v0.0.0-20261221062728-f7afd93b84c1
	github.com/faustbrian/go-migrations/v3 v3.2.2
	github.com/faustbrian/go-organization v0.0.0-20261223102736-1b5603b21c10
	github.com/faustbrian/go-organization/postgres v0.0.0-20261223102736-1b5603b21c10
	github.com/faustbrian/go-password/v2 v2.1.0
	github.com/faustbrian/go-postgres v1.1.1-0.20260912090843-61261695bcc7
	github.com/faustbrian/go-rate-limit/v2 v2.1.0
	github.com/faustbrian/go-secret-envelope/v2 v2.0.3
	github.com/faustbrian/go-transactional-outbox/postgres/identity v0.0.0-20261221033407-7b82e3c62b23
	github.com/jackc/pgx/v5 v5.13.0
)

require (
	filippo.io/age v1.4.0 // indirect
	filippo.io/hpke v0.4.0 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/coreos/go-oidc/v3 v3.21.0 // indirect
	github.com/dlclark/regexp2/v2 v2.14.0 // indirect
	github.com/faustbrian/go-authentication v1.2.2 // indirect
	github.com/faustbrian/go-authentication/oidc v1.1.0 // indirect
	github.com/faustbrian/go-authentication/oidc/v2 v2.0.1-0.20261113095502-c3c7b7cba8f4 // indirect
	github.com/faustbrian/go-authorization/v5 v5.1.0 // indirect
	github.com/faustbrian/go-circuit-breaker v1.1.0 // indirect
	github.com/faustbrian/go-http-middleware/v2 v2.1.1 // indirect
	github.com/faustbrian/go-identity/anonymous v0.0.0-20261130095311-3747b08ccf1d // indirect
	github.com/faustbrian/go-identity/anonymous/postgres v0.0.0-20261130101209-88494ad0eccb // indirect
	github.com/faustbrian/go-identity/http/anonymous v0.0.0-20261130100723-5d83ad7e79cf // indirect
	github.com/faustbrian/go-identity/http/impersonation v0.0.0-20261129232516-f70d32512680 // indirect
	github.com/faustbrian/go-identity/http/magiclink v0.0.0-20261204121710-c70be0396b39 // indirect
	github.com/faustbrian/go-identity/http/mfa v0.0.0-20261212133117-c71cd88cad45 // indirect
	github.com/faustbrian/go-identity/http/oauth v0.0.0-20261204114509-5b9f8790f30b // indirect
	github.com/faustbrian/go-identity/http/oauthserver v0.0.0-20261212174647-9fc7c2c3ea57 // indirect
	github.com/faustbrian/go-identity/http/organization v0.0.0-20261212192915-35e0c771f2f9 // indirect
	github.com/faustbrian/go-identity/http/otp v0.0.0-20261130095311-3747b08ccf1d // indirect
	github.com/faustbrian/go-identity/http/passkey v0.0.0-20261130100206-37ef49012e02 // indirect
	github.com/faustbrian/go-identity/http/phone v0.0.0-20261212121915-8e95893aa3fa // indirect
	github.com/faustbrian/go-identity/http/scim v0.0.0-20261204175907-8c3fbda9551d // indirect
	github.com/faustbrian/go-identity/http/sso v0.0.0-20261212201307-ae743f9b4ee3 // indirect
	github.com/faustbrian/go-identity/i18n v0.0.0-20261205082907-133b39edc2dd // indirect
	github.com/faustbrian/go-identity/impersonation v0.0.0-20261130022610-bd61ce6a057a // indirect
	github.com/faustbrian/go-identity/impersonation/postgres v0.0.0-20261130022610-bd61ce6a057a // indirect
	github.com/faustbrian/go-identity/magiclink v0.0.0-20261204121231-633213d99d6b // indirect
	github.com/faustbrian/go-identity/magiclink/postgres v0.0.0-20261211164915-7708fa5393c7 // indirect
	github.com/faustbrian/go-identity/mfa v0.0.0-20261220081957-1eef5724f4d1 // indirect
	github.com/faustbrian/go-identity/oauth v0.0.0-20261130021044-8a62cfb5d973 // indirect
	github.com/faustbrian/go-identity/oauth/onetap v0.0.0-20261130022610-bd61ce6a057a // indirect
	github.com/faustbrian/go-identity/oauth/postgres v0.0.0-20261204114509-5b9f8790f30b // indirect
	github.com/faustbrian/go-identity/oauth/providers v0.0.0-20261130022610-bd61ce6a057a // indirect
	github.com/faustbrian/go-identity/oauth/proxy v0.0.0-20261129232516-f70d32512680 // indirect
	github.com/faustbrian/go-identity/phone v0.0.0-20261215105204-5b64343a298d // indirect
	github.com/faustbrian/go-identity/risk/valkey v0.0.0-20261130022610-bd61ce6a057a // indirect
	github.com/faustbrian/go-identity/session/valkey v0.0.0-20261130022610-bd61ce6a057a // indirect
	github.com/faustbrian/go-identity/username v0.0.0-20261220062139-e8b912bba3be // indirect
	github.com/faustbrian/go-json-schema/v2 v2.0.2 // indirect
	github.com/faustbrian/go-migrations/v2 v2.0.0 // indirect
	github.com/faustbrian/go-oauth-server v0.0.0-20261226031048-3e4c622324b4 // indirect
	github.com/faustbrian/go-oauth-server/device v0.0.0-20261226031048-3e4c622324b4 // indirect
	github.com/faustbrian/go-oauth-server/oidc v0.0.0-20261226031048-3e4c622324b4 // indirect
	github.com/faustbrian/go-oauth-server/postgres v0.0.0-20261226031048-3e4c622324b4 // indirect
	github.com/faustbrian/go-openapi/v2 v2.1.0 // indirect
	github.com/faustbrian/go-passkey v0.0.0-20261126062737-ca9ab84a0932 // indirect
	github.com/faustbrian/go-passkey/postgres v0.0.0-20261205011502-6297e47f9cf3 // indirect
	github.com/faustbrian/go-scim v0.0.0-20261204152350-ee01eb098846 // indirect
	github.com/faustbrian/go-scim/organization v0.0.0-20261213014213-10b656a85436 // indirect
	github.com/faustbrian/go-scim/postgres v0.0.0-20261213052949-e1dac4ebffdc // indirect
	github.com/faustbrian/go-sso v0.0.0-20261212191918-e5a0f9b0e5ef // indirect
	github.com/faustbrian/go-sso/oauth2 v0.0.0-20261130012707-b851ca25b0c2 // indirect
	github.com/faustbrian/go-sso/oidc v0.0.0-20261212180744-cdb77c5789f5 // indirect
	github.com/faustbrian/go-sso/postgres v0.0.0-20261213054924-ac496abf06b2 // indirect
	github.com/faustbrian/go-sso/saml v0.0.0-20261212090649-5a4015d76d44 // indirect
	github.com/faustbrian/go-transactional-outbox/v2 v2.1.2 // indirect
	github.com/faustbrian/go-webauthn v0.0.0-20261128045753-8003cc30c990 // indirect
	github.com/faustbrian/go-webauthn/postgres v0.0.0-20261128045753-8003cc30c990 // indirect
	github.com/felixge/httpsnoop v1.1.0 // indirect
	github.com/go-jose/go-jose/v4 v4.1.9 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.4 // indirect
	github.com/knroy/go-xml/v2 v2.3.1 // indirect
	github.com/mfridman/interpolate v0.2.0 // indirect
	github.com/nyaruka/phonenumbers/v2 v2.1.0 // indirect
	github.com/pressly/goose/v3 v3.30.2 // indirect
	github.com/valkey-io/valkey-go v1.0.80 // indirect
	go.opentelemetry.io/otel v1.48.0 // indirect
	go.opentelemetry.io/otel/metric v1.48.0 // indirect
	go.opentelemetry.io/otel/trace v1.48.0 // indirect
	go.uber.org/goleak v1.3.0 // indirect
	go.uber.org/multierr v1.11.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/oauth2 v0.38.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
