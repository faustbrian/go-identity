module github.com/faustbrian/go-identity/reference

go 1.27.0

require (
	filippo.io/age v1.4.0
	github.com/coreos/go-oidc/v3 v3.21.0
	github.com/faustbrian/go-audit v1.0.0
	github.com/faustbrian/go-audit/postgres v1.1.1-0.20261204075819-a12500ec2186
	github.com/faustbrian/go-authentication/oidc/v2 v2.0.1-0.20261221060315-613b912c7732
	github.com/faustbrian/go-authentication/v2 v2.1.0
	github.com/faustbrian/go-authentication/v3 v3.0.1-0.20261130081348-ffad6255d76c
	github.com/faustbrian/go-authorization/v3 v3.1.0
	github.com/faustbrian/go-authorization/v4 v4.0.1-0.20261129161619-ccea0014f4c4
	github.com/faustbrian/go-authorization/v5 v5.1.0
	github.com/faustbrian/go-cache/v4 v4.3.2-0.20261217040109-1511de1fda0a
	github.com/faustbrian/go-capability/postgres/identity v0.0.0-20261223093906-7b5d457dd55b
	github.com/faustbrian/go-capability/v2 v2.1.1-0.20261220090830-f3d12263605d
	github.com/faustbrian/go-clock v1.2.1
	github.com/faustbrian/go-http-client/v2 v2.1.0
	github.com/faustbrian/go-identifier/v2 v2.1.0
	github.com/faustbrian/go-identity v0.0.0-20261223124605-63c36d4056a2
	github.com/faustbrian/go-identity/anonymous v0.0.0-20261221044915-2541503f18f4
	github.com/faustbrian/go-identity/anonymous/postgres v0.0.0-20261223010906-6ee279048385
	github.com/faustbrian/go-identity/apikey v0.0.0-20261221110501-9366c84d55e5
	github.com/faustbrian/go-identity/apikey/postgres v0.0.0-20261222102440-9edfb50820af
	github.com/faustbrian/go-identity/apikey/valkey v0.0.0-20261220061606-fdb9220d183d
	github.com/faustbrian/go-identity/delivery v0.0.0-20261221023301-c8022fb7f0b7
	github.com/faustbrian/go-identity/delivery/postgres v0.0.0-20261223093258-dffa3adac69d
	github.com/faustbrian/go-identity/email v0.0.0-20261221095732-e917ae3d20e3
	github.com/faustbrian/go-identity/http v0.0.0-20261223144720-0e8aa55f7c9a
	github.com/faustbrian/go-identity/http/anonymous v0.0.0-20261221065325-c5ad41298e03
	github.com/faustbrian/go-identity/http/apikey v0.0.0-20261221072841-fcc48f1460a7
	github.com/faustbrian/go-identity/http/authorization v0.0.0-20261223154747-edca679d072e
	github.com/faustbrian/go-identity/http/email v0.0.0-20261222155206-7bda0e5a7f1b
	github.com/faustbrian/go-identity/http/impersonation v0.0.0-20261220052738-bbbd61764745
	github.com/faustbrian/go-identity/http/magiclink v0.0.0-20261221085055-a18ccccd5584
	github.com/faustbrian/go-identity/http/mfa v0.0.0-20261223040916-4b1606af684f
	github.com/faustbrian/go-identity/http/oauth v0.0.0-20261223161631-dfa40628e38a
	github.com/faustbrian/go-identity/http/oauthserver v0.0.0-20261222182941-b6975255100f
	github.com/faustbrian/go-identity/http/organization v0.0.0-20261223171013-495cd0e8ec9b
	github.com/faustbrian/go-identity/http/otp v0.0.0-20261223125135-70ba4e385f09
	github.com/faustbrian/go-identity/http/passkey v0.0.0-20261223104506-e464e6b1ae26
	github.com/faustbrian/go-identity/http/password v0.0.0-20261223125135-70ba4e385f09
	github.com/faustbrian/go-identity/http/phone v0.0.0-20261215144937-fc4f60987e12
	github.com/faustbrian/go-identity/http/scim v0.0.0-20261221111812-68a17b70e416
	github.com/faustbrian/go-identity/http/session v0.0.0-20261223044937-591d0f520a9a
	github.com/faustbrian/go-identity/http/sso v0.0.0-20261223123401-abd2806e218f
	github.com/faustbrian/go-identity/i18n v0.0.0-20261220084503-174beed8032b
	github.com/faustbrian/go-identity/impersonation v0.0.0-20261130022610-bd61ce6a057a
	github.com/faustbrian/go-identity/impersonation/postgres v0.0.0-20261220051026-af0efcf3b1fa
	github.com/faustbrian/go-identity/magiclink v0.0.0-20261221084129-76f5a44abc6b
	github.com/faustbrian/go-identity/magiclink/postgres v0.0.0-20261221085055-a18ccccd5584
	github.com/faustbrian/go-identity/mfa v0.0.0-20261221100135-f2723fa26144
	github.com/faustbrian/go-identity/mfa/postgres v0.0.0-20261223103649-9f44bdd4c400
	github.com/faustbrian/go-identity/oauth v0.0.0-20261223161253-7677deeba800
	github.com/faustbrian/go-identity/oauth/onetap v0.0.0-20261220074124-181bb82df2ca
	github.com/faustbrian/go-identity/oauth/postgres v0.0.0-20261223161159-2bf710808c11
	github.com/faustbrian/go-identity/oauth/providers v0.0.0-20261213150137-541ccc9fdf83
	github.com/faustbrian/go-identity/oauth/proxy v0.0.0-20261220065924-0c3a68526b66
	github.com/faustbrian/go-identity/otp v0.0.0-20261223050721-bb86dce9d482
	github.com/faustbrian/go-identity/otp/postgres v0.0.0-20261223150311-601f3088733f
	github.com/faustbrian/go-identity/password v0.0.0-20261222073154-0fc235c54d2f
	github.com/faustbrian/go-identity/password/postgres v0.0.0-20261223125135-70ba4e385f09
	github.com/faustbrian/go-identity/phone v0.0.0-20261215105204-5b64343a298d
	github.com/faustbrian/go-identity/postgres v0.0.0-20261223154747-edca679d072e
	github.com/faustbrian/go-identity/risk v0.0.0-20261223061310-86021c983f1a
	github.com/faustbrian/go-identity/risk/captcha v0.0.0-20261018051421-b43abdfb9848
	github.com/faustbrian/go-identity/risk/captcha/captchafox v0.0.0-20261220115823-f07582fac86e
	github.com/faustbrian/go-identity/risk/captcha/hcaptcha v0.0.0-20261220115823-f07582fac86e
	github.com/faustbrian/go-identity/risk/captcha/recaptcha v0.0.0-20261220103101-364606dcfc9d
	github.com/faustbrian/go-identity/risk/captcha/turnstile v0.0.0-20261220115823-f07582fac86e
	github.com/faustbrian/go-identity/risk/hibp v0.0.0-20261220125905-9086081bdc48
	github.com/faustbrian/go-identity/risk/postgres v0.0.0-20261223084403-7c5ac8dd6be7
	github.com/faustbrian/go-identity/risk/valkey v0.0.0-20261223142828-1a587055dde8
	github.com/faustbrian/go-identity/session v0.0.0-20261223154747-edca679d072e
	github.com/faustbrian/go-identity/session/postgres v0.0.0-20261223150311-601f3088733f
	github.com/faustbrian/go-identity/session/valkey v0.0.0-20261221111633-dd75c3011699
	github.com/faustbrian/go-identity/username v0.0.0-20261220062139-e8b912bba3be
	github.com/faustbrian/go-migrations/v3 v3.2.2
	github.com/faustbrian/go-oauth-server v0.0.0-20261222182237-52eb18702303
	github.com/faustbrian/go-oauth-server/device v0.0.0-20261220073952-213e7af88969
	github.com/faustbrian/go-oauth-server/oidc v0.0.0-20261220132905-1ba50a5a7d4f
	github.com/faustbrian/go-oauth-server/postgres v0.0.0-20261221110205-a5874af47932
	github.com/faustbrian/go-openapi/v2 v2.1.0
	github.com/faustbrian/go-organization v0.0.0-20261222203713-1fc635db4278
	github.com/faustbrian/go-organization/postgres v0.0.0-20261222203713-1fc635db4278
	github.com/faustbrian/go-passkey v0.0.0-20261222174954-a922af290bf5
	github.com/faustbrian/go-passkey/postgres v0.0.0-20261223140107-a48fafa55942
	github.com/faustbrian/go-password/v2 v2.1.0
	github.com/faustbrian/go-postgres v1.1.1-0.20260912090843-61261695bcc7
	github.com/faustbrian/go-rate-limit/v2 v2.1.0
	github.com/faustbrian/go-scim v0.0.0-20261221065145-0c3f0804d6d9
	github.com/faustbrian/go-scim/organization v0.0.0-20261220063108-be418ef769e3
	github.com/faustbrian/go-scim/postgres v0.0.0-20261222181212-4def9f26b3b5
	github.com/faustbrian/go-secret-envelope/v2 v2.0.3
	github.com/faustbrian/go-sso v0.0.0-20261223103446-e276d150ba28
	github.com/faustbrian/go-sso/domain-verification v0.0.0-20261114033730-562e61a62734
	github.com/faustbrian/go-sso/oauth2 v0.0.0-20261221070703-4151171568de
	github.com/faustbrian/go-sso/oidc v0.0.0-20261220131601-d540d4a319de
	github.com/faustbrian/go-sso/postgres v0.0.0-20261223123004-35eca9e640cc
	github.com/faustbrian/go-sso/saml v0.0.0-20261220120144-c9030c5362cb
	github.com/faustbrian/go-transactional-outbox/postgres/identity v0.0.0-20261222180000-b7f5678c2cbf
	github.com/faustbrian/go-transactional-outbox/v2 v2.1.2
	github.com/faustbrian/go-webauthn v0.0.0-20261222070629-4d49dd76443b
	github.com/faustbrian/go-webauthn/postgres v0.0.0-20261222070629-4d49dd76443b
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
	github.com/faustbrian/go-identity/http/platform v0.0.0-20261223152827-0e953d0225a3 // indirect
	github.com/faustbrian/go-json-schema/v2 v2.0.2 // indirect
	github.com/faustbrian/go-migrations/v2 v2.0.0 // indirect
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
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
