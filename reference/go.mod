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
	github.com/faustbrian/go-authorization/v4 v4.0.1-0.20261129161619-ccea0014f4c4
	github.com/faustbrian/go-capability/postgres/identity v0.0.0-20261220074931-be7d744c47db
	github.com/faustbrian/go-capability/v2 v2.1.1-0.20261220064427-add80efc27d3
	github.com/faustbrian/go-clock v1.2.1
	github.com/faustbrian/go-http-client/v2 v2.1.0
	github.com/faustbrian/go-identifier/v2 v2.1.0
	github.com/faustbrian/go-identity v0.0.0-20261220090202-0a0f0fac99f2
	github.com/faustbrian/go-identity/anonymous v0.0.0-20261215102931-77a925e406d0
	github.com/faustbrian/go-identity/anonymous/postgres v0.0.0-20261220091244-37cd5b4303ef
	github.com/faustbrian/go-identity/apikey v0.0.0-20261220083058-0ea0505ffbd8
	github.com/faustbrian/go-identity/apikey/postgres v0.0.0-20261220083558-3f78abde7ff7
	github.com/faustbrian/go-identity/apikey/valkey v0.0.0-20261220061606-fdb9220d183d
	github.com/faustbrian/go-identity/delivery v0.0.0-20261220073612-ec0e8a0fe838
	github.com/faustbrian/go-identity/delivery/postgres v0.0.0-20261220073827-4a6eeb77e34a
	github.com/faustbrian/go-identity/email v0.0.0-20261130091526-b13c306ed19c
	github.com/faustbrian/go-identity/http v0.0.0-20261220051243-0e5e359a1782
	github.com/faustbrian/go-identity/http/anonymous v0.0.0-20261220091245-323bbf587510
	github.com/faustbrian/go-identity/http/apikey v0.0.0-20261220083558-3f78abde7ff7
	github.com/faustbrian/go-identity/http/email v0.0.0-20261204101515-94eae9137e3f
	github.com/faustbrian/go-identity/http/impersonation v0.0.0-20261220052738-bbbd61764745
	github.com/faustbrian/go-identity/http/magiclink v0.0.0-20261220072011-014f68746bd4
	github.com/faustbrian/go-identity/http/mfa v0.0.0-20261217131114-6192a82e8fbd
	github.com/faustbrian/go-identity/http/oauth v0.0.0-20261220074510-9b94be974115
	github.com/faustbrian/go-identity/http/oauthserver v0.0.0-20261220091018-2c7d621b5bc5
	github.com/faustbrian/go-identity/http/organization v0.0.0-20261220074700-87be3801eabd
	github.com/faustbrian/go-identity/http/otp v0.0.0-20261220061159-9aa073cf4576
	github.com/faustbrian/go-identity/http/passkey v0.0.0-20261220085535-1304cbf73583
	github.com/faustbrian/go-identity/http/password v0.0.0-20261216172021-91acd6809ec5
	github.com/faustbrian/go-identity/http/phone v0.0.0-20261215144937-fc4f60987e12
	github.com/faustbrian/go-identity/http/scim v0.0.0-20261217142504-93dd3e3d8a50
	github.com/faustbrian/go-identity/http/session v0.0.0-20261220090203-997164988657
	github.com/faustbrian/go-identity/http/sso v0.0.0-20261220074932-50d0eb7cca50
	github.com/faustbrian/go-identity/i18n v0.0.0-20261220084503-174beed8032b
	github.com/faustbrian/go-identity/impersonation v0.0.0-20261130022610-bd61ce6a057a
	github.com/faustbrian/go-identity/impersonation/postgres v0.0.0-20261220051026-af0efcf3b1fa
	github.com/faustbrian/go-identity/magiclink v0.0.0-20261220071239-ea4923544f3d
	github.com/faustbrian/go-identity/magiclink/postgres v0.0.0-20261220072011-af26f09d3773
	github.com/faustbrian/go-identity/mfa v0.0.0-20261220081957-1eef5724f4d1
	github.com/faustbrian/go-identity/mfa/postgres v0.0.0-20261220082656-b90d70f7c0d3
	github.com/faustbrian/go-identity/oauth v0.0.0-20261220073837-51a21f851e5c
	github.com/faustbrian/go-identity/oauth/onetap v0.0.0-20261220074124-181bb82df2ca
	github.com/faustbrian/go-identity/oauth/postgres v0.0.0-20261220080609-7f350f3c2dc6
	github.com/faustbrian/go-identity/oauth/providers v0.0.0-20261213150137-541ccc9fdf83
	github.com/faustbrian/go-identity/oauth/proxy v0.0.0-20261220065924-0c3a68526b66
	github.com/faustbrian/go-identity/otp v0.0.0-20261214104406-7f39799deeed
	github.com/faustbrian/go-identity/otp/postgres v0.0.0-20261220082907-9cd4ea5e0b1a
	github.com/faustbrian/go-identity/password v0.0.0-20261214040717-6156b5a5efa4
	github.com/faustbrian/go-identity/password/postgres v0.0.0-20261220070311-cd195f362505
	github.com/faustbrian/go-identity/phone v0.0.0-20261215105204-5b64343a298d
	github.com/faustbrian/go-identity/postgres v0.0.0-20261220090704-0872cf0cb36a
	github.com/faustbrian/go-identity/risk v0.0.0-20261220060228-0938c5bf38b8
	github.com/faustbrian/go-identity/risk/captcha v0.0.0-20261018051421-b43abdfb9848
	github.com/faustbrian/go-identity/risk/captcha/captchafox v0.0.0-20261018053946-911f26167e09
	github.com/faustbrian/go-identity/risk/captcha/hcaptcha v0.0.0-20261018045605-cb04798ac2bf
	github.com/faustbrian/go-identity/risk/captcha/recaptcha v0.0.0-20261018041037-21458eea2245
	github.com/faustbrian/go-identity/risk/captcha/turnstile v0.0.0-20261220074124-a361a3044fab
	github.com/faustbrian/go-identity/risk/hibp v0.0.0-20261129232516-f70d32512680
	github.com/faustbrian/go-identity/risk/postgres v0.0.0-20261220082906-4c4ee67d3d43
	github.com/faustbrian/go-identity/risk/valkey v0.0.0-20261130022610-bd61ce6a057a
	github.com/faustbrian/go-identity/session v0.0.0-20261220073837-51a21f851e5c
	github.com/faustbrian/go-identity/session/postgres v0.0.0-20261220090830-6af7f2cafa32
	github.com/faustbrian/go-identity/session/valkey v0.0.0-20261130022610-bd61ce6a057a
	github.com/faustbrian/go-identity/username v0.0.0-20261220062139-e8b912bba3be
	github.com/faustbrian/go-migrations/v3 v3.2.2
	github.com/faustbrian/go-oauth-server v0.0.0-20261220090202-8bf1e838186d
	github.com/faustbrian/go-oauth-server/device v0.0.0-20261220073952-213e7af88969
	github.com/faustbrian/go-oauth-server/oidc v0.0.0-20261220090341-82f089b81428
	github.com/faustbrian/go-oauth-server/postgres v0.0.0-20261220091033-d61be159f001
	github.com/faustbrian/go-openapi/v2 v2.1.0
	github.com/faustbrian/go-organization v0.0.0-20261220090202-cf39b7f0afe5
	github.com/faustbrian/go-organization/postgres v0.0.0-20261220090517-311296cefb56
	github.com/faustbrian/go-passkey v0.0.0-20261126062737-ca9ab84a0932
	github.com/faustbrian/go-passkey/postgres v0.0.0-20261220083648-703b3d38b52b
	github.com/faustbrian/go-password/v2 v2.1.0
	github.com/faustbrian/go-postgres v1.1.1-0.20260912090843-61261695bcc7
	github.com/faustbrian/go-rate-limit/v2 v2.1.0
	github.com/faustbrian/go-scim v0.0.0-20261220082625-5b25bae3375d
	github.com/faustbrian/go-scim/organization v0.0.0-20261220063108-be418ef769e3
	github.com/faustbrian/go-scim/postgres v0.0.0-20261220082906-31d863c79ada
	github.com/faustbrian/go-secret-envelope/v2 v2.0.3
	github.com/faustbrian/go-sso v0.0.0-20261220083648-32fd944fcc4a
	github.com/faustbrian/go-sso/oauth2 v0.0.0-20261220055900-40fa84126735
	github.com/faustbrian/go-sso/oidc v0.0.0-20261220084131-a7dbe74b1e10
	github.com/faustbrian/go-sso/postgres v0.0.0-20261220084316-6e7a5254ccc6
	github.com/faustbrian/go-sso/saml v0.0.0-20261220081640-88f98a723517
	github.com/faustbrian/go-transactional-outbox/postgres/identity v0.0.0-20261220073339-d636e02b1f4d
	github.com/faustbrian/go-transactional-outbox/v2 v2.1.2
	github.com/faustbrian/go-webauthn v0.0.0-20261220043835-d68f8af7b419
	github.com/faustbrian/go-webauthn/postgres v0.0.0-20261220073339-b9ef9a42e7a7
	github.com/jackc/pgx/v5 v5.13.0
	github.com/knroy/go-xml/v2 v2.3.1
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
	github.com/faustbrian/go-authentication/oidc/v2 v2.0.1-0.20261113095502-c3c7b7cba8f4 // indirect
	github.com/faustbrian/go-circuit-breaker v1.1.0 // indirect
	github.com/faustbrian/go-http-middleware/v2 v2.1.1 // indirect
	github.com/faustbrian/go-json-schema/v2 v2.0.2 // indirect
	github.com/faustbrian/go-migrations/v2 v2.0.0 // indirect
	github.com/faustbrian/go-sso/domain-verification v0.0.0-20261114033730-562e61a62734 // indirect
	github.com/felixge/httpsnoop v1.1.0 // indirect
	github.com/go-jose/go-jose/v4 v4.1.9 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.4 // indirect
	github.com/mfridman/interpolate v0.2.0 // indirect
	github.com/miekg/dns v1.1.73 // indirect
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
