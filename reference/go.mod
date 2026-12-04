module github.com/faustbrian/go-identity/reference

go 1.27.0

require (
	filippo.io/age v1.4.0
	github.com/coreos/go-oidc/v3 v3.21.0
	github.com/faustbrian/go-audit v1.0.0
	github.com/faustbrian/go-audit/postgres v1.1.1-0.20261204075819-a12500ec2186
	github.com/faustbrian/go-authentication/v2 v2.1.0
	github.com/faustbrian/go-authentication/v3 v3.0.1-0.20261130081348-ffad6255d76c
	github.com/faustbrian/go-authorization/v3 v3.1.0
	github.com/faustbrian/go-capability/postgres/identity v0.0.0-20261204185023-31dce73dd962
	github.com/faustbrian/go-capability/v2 v2.1.0
	github.com/faustbrian/go-clock v1.2.1
	github.com/faustbrian/go-http-client/v2 v2.1.0
	github.com/faustbrian/go-identifier/v2 v2.1.0
	github.com/faustbrian/go-identity v0.0.0-20261204065715-af2fc185bde8
	github.com/faustbrian/go-identity/anonymous v0.0.0-20261130095311-3747b08ccf1d
	github.com/faustbrian/go-identity/anonymous/postgres v0.0.0-20261130101209-88494ad0eccb
	github.com/faustbrian/go-identity/apikey v0.0.0-20261130022610-bd61ce6a057a
	github.com/faustbrian/go-identity/apikey/postgres v0.0.0-20261202060034-49ee4c6663c6
	github.com/faustbrian/go-identity/delivery v0.0.0-20261130021044-8a62cfb5d973
	github.com/faustbrian/go-identity/delivery/postgres v0.0.0-20261130022610-bd61ce6a057a
	github.com/faustbrian/go-identity/email v0.0.0-20261130091526-b13c306ed19c
	github.com/faustbrian/go-identity/http v0.0.0-20261204193142-c1c42e3d24cf
	github.com/faustbrian/go-identity/http/anonymous v0.0.0-20261130100723-5d83ad7e79cf
	github.com/faustbrian/go-identity/http/apikey v0.0.0-20261130103105-ef7be5273c3c
	github.com/faustbrian/go-identity/http/email v0.0.0-20261204101515-94eae9137e3f
	github.com/faustbrian/go-identity/http/impersonation v0.0.0-20261129232516-f70d32512680
	github.com/faustbrian/go-identity/http/magiclink v0.0.0-20261204121710-c70be0396b39
	github.com/faustbrian/go-identity/http/mfa v0.0.0-20261130100206-37ef49012e02
	github.com/faustbrian/go-identity/http/oauth v0.0.0-20261204114509-5b9f8790f30b
	github.com/faustbrian/go-identity/http/oauthserver v0.0.0-20261204193456-c50266c9927a
	github.com/faustbrian/go-identity/http/organization v0.0.0-20261204134830-0d26a52797cf
	github.com/faustbrian/go-identity/http/otp v0.0.0-20261130095311-3747b08ccf1d
	github.com/faustbrian/go-identity/http/passkey v0.0.0-20261130100206-37ef49012e02
	github.com/faustbrian/go-identity/http/password v0.0.0-20261204191559-33753ebda425
	github.com/faustbrian/go-identity/http/phone v0.0.0-20261130103105-ef7be5273c3c
	github.com/faustbrian/go-identity/http/scim v0.0.0-20261204175907-8c3fbda9551d
	github.com/faustbrian/go-identity/http/session v0.0.0-20261204135117-45f26cb5afa6
	github.com/faustbrian/go-identity/http/sso v0.0.0-20261130103105-ef7be5273c3c
	github.com/faustbrian/go-identity/i18n v0.0.0-20261204092104-d367726b7595
	github.com/faustbrian/go-identity/impersonation v0.0.0-20261130022610-bd61ce6a057a
	github.com/faustbrian/go-identity/impersonation/postgres v0.0.0-20261130022610-bd61ce6a057a
	github.com/faustbrian/go-identity/magiclink v0.0.0-20261204121231-633213d99d6b
	github.com/faustbrian/go-identity/magiclink/postgres v0.0.0-20261204121710-c70be0396b39
	github.com/faustbrian/go-identity/mfa v0.0.0-20261130085915-d1669a70052b
	github.com/faustbrian/go-identity/mfa/postgres v0.0.0-20261204082436-fcba7c1a10cd
	github.com/faustbrian/go-identity/oauth v0.0.0-20261130021044-8a62cfb5d973
	github.com/faustbrian/go-identity/oauth/onetap v0.0.0-20261130022610-bd61ce6a057a
	github.com/faustbrian/go-identity/oauth/postgres v0.0.0-20261204114509-5b9f8790f30b
	github.com/faustbrian/go-identity/oauth/providers v0.0.0-20261130022610-bd61ce6a057a
	github.com/faustbrian/go-identity/oauth/proxy v0.0.0-20261129232516-f70d32512680
	github.com/faustbrian/go-identity/otp v0.0.0-20261130091526-b13c306ed19c
	github.com/faustbrian/go-identity/otp/postgres v0.0.0-20261204100157-b4b151e7630a
	github.com/faustbrian/go-identity/password v0.0.0-20261204183602-393f84d8ad84
	github.com/faustbrian/go-identity/password/postgres v0.0.0-20261204185756-54470990db3b
	github.com/faustbrian/go-identity/phone v0.0.0-20261130094019-481305d3078f
	github.com/faustbrian/go-identity/postgres v0.0.0-20261204183602-393f84d8ad84
	github.com/faustbrian/go-identity/risk v0.0.0-20261204183602-393f84d8ad84
	github.com/faustbrian/go-identity/risk/captcha v0.0.0-20261018051421-b43abdfb9848
	github.com/faustbrian/go-identity/risk/captcha/captchafox v0.0.0-20261018053946-911f26167e09
	github.com/faustbrian/go-identity/risk/captcha/hcaptcha v0.0.0-20261018045605-cb04798ac2bf
	github.com/faustbrian/go-identity/risk/captcha/recaptcha v0.0.0-20261018041037-21458eea2245
	github.com/faustbrian/go-identity/risk/captcha/turnstile v0.0.0-20261018035337-d10a829f89b5
	github.com/faustbrian/go-identity/risk/hibp v0.0.0-20261129232516-f70d32512680
	github.com/faustbrian/go-identity/risk/postgres v0.0.0-20261130034939-ee6dfa82ce89
	github.com/faustbrian/go-identity/risk/valkey v0.0.0-20261130022610-bd61ce6a057a
	github.com/faustbrian/go-identity/session v0.0.0-20261203093527-b6f1f088e417
	github.com/faustbrian/go-identity/session/postgres v0.0.0-20261204134830-0d26a52797cf
	github.com/faustbrian/go-identity/session/valkey v0.0.0-20261130022610-bd61ce6a057a
	github.com/faustbrian/go-identity/username v0.0.0-20261130091526-b13c306ed19c
	github.com/faustbrian/go-migrations/v3 v3.2.2
	github.com/faustbrian/go-oauth-server v0.0.0-20261204172934-225456931669
	github.com/faustbrian/go-oauth-server/device v0.0.0-20261130090509-160a2f6851d9
	github.com/faustbrian/go-oauth-server/oidc v0.0.0-20261204173851-800afb292d23
	github.com/faustbrian/go-oauth-server/postgres v0.0.0-20261204175042-136d190abe97
	github.com/faustbrian/go-openapi/v2 v2.1.0
	github.com/faustbrian/go-organization v0.0.0-20261202083413-04c3c75c2bf0
	github.com/faustbrian/go-organization/postgres v0.0.0-20261204173217-5f1ef9741a5a
	github.com/faustbrian/go-passkey v0.0.0-20261126062737-ca9ab84a0932
	github.com/faustbrian/go-passkey/postgres v0.0.0-20261204084621-55785e2c23da
	github.com/faustbrian/go-password/v2 v2.1.0
	github.com/faustbrian/go-postgres v1.1.1-0.20260912090843-61261695bcc7
	github.com/faustbrian/go-rate-limit/v2 v2.1.0
	github.com/faustbrian/go-scim v0.0.0-20261204152350-ee01eb098846
	github.com/faustbrian/go-scim/organization v0.0.0-20261130021429-970ad07e586b
	github.com/faustbrian/go-scim/postgres v0.0.0-20261204175019-b4190f87df1d
	github.com/faustbrian/go-secret-envelope/v2 v2.0.2
	github.com/faustbrian/go-sso v0.0.0-20261130012707-b851ca25b0c2
	github.com/faustbrian/go-sso/oauth2 v0.0.0-20261130012707-b851ca25b0c2
	github.com/faustbrian/go-sso/oidc v0.0.0-20261130012707-b851ca25b0c2
	github.com/faustbrian/go-sso/postgres v0.0.0-20261130112522-4ddcc8db21ba
	github.com/faustbrian/go-sso/saml v0.0.0-20261130012707-b851ca25b0c2
	github.com/faustbrian/go-transactional-outbox/postgres/identity v0.0.0-20261126134407-a906b32ea083
	github.com/faustbrian/go-transactional-outbox/v2 v2.1.1
	github.com/faustbrian/go-webauthn v0.0.0-20261128045753-8003cc30c990
	github.com/faustbrian/go-webauthn/postgres v0.0.0-20261128045753-8003cc30c990
	github.com/jackc/pgx/v5 v5.13.0
	github.com/knroy/go-xml/v2 v2.3.1
	golang.org/x/sys v0.50.0
)

require (
	filippo.io/hpke v0.4.0 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/dlclark/regexp2/v2 v2.14.0 // indirect
	github.com/faustbrian/go-authentication v1.2.2 // indirect
	github.com/faustbrian/go-authentication/oidc v1.1.0 // indirect
	github.com/faustbrian/go-authentication/oidc/v2 v2.0.1-0.20261113095502-c3c7b7cba8f4 // indirect
	github.com/faustbrian/go-circuit-breaker v1.1.0 // indirect
	github.com/faustbrian/go-http-middleware/v2 v2.1.0 // indirect
	github.com/faustbrian/go-json-schema/v2 v2.0.2 // indirect
	github.com/faustbrian/go-migrations/v2 v2.0.0 // indirect
	github.com/felixge/httpsnoop v1.1.0 // indirect
	github.com/go-jose/go-jose/v4 v4.1.9 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.4 // indirect
	github.com/mfridman/interpolate v0.2.0 // indirect
	github.com/nyaruka/phonenumbers/v2 v2.1.0 // indirect
	github.com/pressly/goose/v3 v3.30.2 // indirect
	github.com/valkey-io/valkey-go v1.0.80 // indirect
	go.opentelemetry.io/otel v1.47.0 // indirect
	go.opentelemetry.io/otel/metric v1.47.0 // indirect
	go.opentelemetry.io/otel/trace v1.47.0 // indirect
	go.uber.org/multierr v1.11.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/oauth2 v0.38.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
