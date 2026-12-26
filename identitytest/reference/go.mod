module github.com/faustbrian/go-identity/identitytest/reference

go 1.27.0

require (
	github.com/faustbrian/go-authorization/v3 v3.1.0
	github.com/faustbrian/go-identity v0.0.0-20261226023519-d5604bb749d3
	github.com/faustbrian/go-identity/http v0.0.0-20261220051243-0e5e359a1782
	github.com/faustbrian/go-identity/oauth/providers v0.0.0-20261213150137-541ccc9fdf83
	github.com/faustbrian/go-identity/reference v0.0.0-20261221030537-91b850ef3873
	github.com/faustbrian/go-identity/risk v0.0.0-20261220115733-b33d790b1bc2
	github.com/faustbrian/go-postgres v1.1.1-0.20260912090843-61261695bcc7
)

require (
	filippo.io/age v1.4.0 // indirect
	filippo.io/hpke v0.4.0 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/coreos/go-oidc/v3 v3.21.0 // indirect
	github.com/dlclark/regexp2/v2 v2.14.0 // indirect
	github.com/faustbrian/go-audit v1.0.0 // indirect
	github.com/faustbrian/go-audit/postgres v1.1.1-0.20261204075819-a12500ec2186 // indirect
	github.com/faustbrian/go-authentication v1.2.2 // indirect
	github.com/faustbrian/go-authentication/oidc v1.1.0 // indirect
	github.com/faustbrian/go-authentication/oidc/v2 v2.0.1-0.20261113095502-c3c7b7cba8f4 // indirect
	github.com/faustbrian/go-authentication/v2 v2.1.0 // indirect
	github.com/faustbrian/go-authentication/v3 v3.0.1-0.20261130081348-ffad6255d76c // indirect
	github.com/faustbrian/go-authorization/v4 v4.0.1-0.20261129161619-ccea0014f4c4 // indirect
	github.com/faustbrian/go-capability/postgres/identity v0.0.0-20261220074931-be7d744c47db // indirect
	github.com/faustbrian/go-capability/v2 v2.1.1-0.20261220090830-f3d12263605d // indirect
	github.com/faustbrian/go-circuit-breaker v1.1.0 // indirect
	github.com/faustbrian/go-clock v1.2.1 // indirect
	github.com/faustbrian/go-http-client/v2 v2.1.0 // indirect
	github.com/faustbrian/go-http-middleware/v2 v2.1.1 // indirect
	github.com/faustbrian/go-identifier/v2 v2.1.0 // indirect
	github.com/faustbrian/go-identity/anonymous v0.0.0-20261215102931-77a925e406d0 // indirect
	github.com/faustbrian/go-identity/anonymous/postgres v0.0.0-20261220091244-37cd5b4303ef // indirect
	github.com/faustbrian/go-identity/apikey v0.0.0-20261220121849-01124c95ce87 // indirect
	github.com/faustbrian/go-identity/apikey/postgres v0.0.0-20261220125043-b73c319fe202 // indirect
	github.com/faustbrian/go-identity/apikey/valkey v0.0.0-20261220061606-fdb9220d183d // indirect
	github.com/faustbrian/go-identity/delivery v0.0.0-20261221023301-c8022fb7f0b7 // indirect
	github.com/faustbrian/go-identity/delivery/postgres v0.0.0-20261221023807-61d73e2fb828 // indirect
	github.com/faustbrian/go-identity/email v0.0.0-20261220125255-55585014826c // indirect
	github.com/faustbrian/go-identity/http/anonymous v0.0.0-20261220091245-323bbf587510 // indirect
	github.com/faustbrian/go-identity/http/apikey v0.0.0-20261220124926-5f9e8c704af9 // indirect
	github.com/faustbrian/go-identity/http/email v0.0.0-20261204101515-94eae9137e3f // indirect
	github.com/faustbrian/go-identity/http/impersonation v0.0.0-20261220052738-bbbd61764745 // indirect
	github.com/faustbrian/go-identity/http/magiclink v0.0.0-20261220072011-014f68746bd4 // indirect
	github.com/faustbrian/go-identity/http/mfa v0.0.0-20261217131114-6192a82e8fbd // indirect
	github.com/faustbrian/go-identity/http/oauth v0.0.0-20261220074510-9b94be974115 // indirect
	github.com/faustbrian/go-identity/http/oauthserver v0.0.0-20261220132300-2d1b4a76b802 // indirect
	github.com/faustbrian/go-identity/http/organization v0.0.0-20261221023026-da9ab228a197 // indirect
	github.com/faustbrian/go-identity/http/otp v0.0.0-20261220061159-9aa073cf4576 // indirect
	github.com/faustbrian/go-identity/http/passkey v0.0.0-20261220085535-1304cbf73583 // indirect
	github.com/faustbrian/go-identity/http/password v0.0.0-20261220092523-75eabdfce647 // indirect
	github.com/faustbrian/go-identity/http/phone v0.0.0-20261215144937-fc4f60987e12 // indirect
	github.com/faustbrian/go-identity/http/scim v0.0.0-20261217142504-93dd3e3d8a50 // indirect
	github.com/faustbrian/go-identity/http/session v0.0.0-20261220090203-997164988657 // indirect
	github.com/faustbrian/go-identity/http/sso v0.0.0-20261220105402-49e9fcc2d613 // indirect
	github.com/faustbrian/go-identity/i18n v0.0.0-20261220084503-174beed8032b // indirect
	github.com/faustbrian/go-identity/impersonation v0.0.0-20261130022610-bd61ce6a057a // indirect
	github.com/faustbrian/go-identity/impersonation/postgres v0.0.0-20261220051026-af0efcf3b1fa // indirect
	github.com/faustbrian/go-identity/magiclink v0.0.0-20261220071239-ea4923544f3d // indirect
	github.com/faustbrian/go-identity/magiclink/postgres v0.0.0-20261220072011-af26f09d3773 // indirect
	github.com/faustbrian/go-identity/mfa v0.0.0-20261220081957-1eef5724f4d1 // indirect
	github.com/faustbrian/go-identity/mfa/postgres v0.0.0-20261220141607-397ea05d933f // indirect
	github.com/faustbrian/go-identity/oauth v0.0.0-20261220090203-44f30798dba0 // indirect
	github.com/faustbrian/go-identity/oauth/onetap v0.0.0-20261220074124-181bb82df2ca // indirect
	github.com/faustbrian/go-identity/oauth/postgres v0.0.0-20261220080609-7f350f3c2dc6 // indirect
	github.com/faustbrian/go-identity/oauth/proxy v0.0.0-20261220065924-0c3a68526b66 // indirect
	github.com/faustbrian/go-identity/otp v0.0.0-20261214104406-7f39799deeed // indirect
	github.com/faustbrian/go-identity/otp/postgres v0.0.0-20261220082907-9cd4ea5e0b1a // indirect
	github.com/faustbrian/go-identity/password v0.0.0-20261220092246-067fc68e85fa // indirect
	github.com/faustbrian/go-identity/password/postgres v0.0.0-20261220092522-c974aae69fb8 // indirect
	github.com/faustbrian/go-identity/phone v0.0.0-20261215105204-5b64343a298d // indirect
	github.com/faustbrian/go-identity/postgres v0.0.0-20261221042534-2424635a6519 // indirect
	github.com/faustbrian/go-identity/risk/hibp v0.0.0-20261220125905-9086081bdc48 // indirect
	github.com/faustbrian/go-identity/risk/postgres v0.0.0-20261220131601-71bdc385cedf // indirect
	github.com/faustbrian/go-identity/risk/valkey v0.0.0-20261220105112-8d40366a04ac // indirect
	github.com/faustbrian/go-identity/session v0.0.0-20261221054058-d09552b74f62 // indirect
	github.com/faustbrian/go-identity/session/postgres v0.0.0-20261221062728-f7afd93b84c1 // indirect
	github.com/faustbrian/go-identity/session/valkey v0.0.0-20261130022610-bd61ce6a057a // indirect
	github.com/faustbrian/go-identity/username v0.0.0-20261220062139-e8b912bba3be // indirect
	github.com/faustbrian/go-json-schema/v2 v2.0.2 // indirect
	github.com/faustbrian/go-migrations/v2 v2.0.0 // indirect
	github.com/faustbrian/go-migrations/v3 v3.2.2 // indirect
	github.com/faustbrian/go-oauth-server v0.0.0-20261226031048-3e4c622324b4 // indirect
	github.com/faustbrian/go-oauth-server/device v0.0.0-20261226031048-3e4c622324b4 // indirect
	github.com/faustbrian/go-oauth-server/oidc v0.0.0-20261226031048-3e4c622324b4 // indirect
	github.com/faustbrian/go-oauth-server/postgres v0.0.0-20261226031048-3e4c622324b4 // indirect
	github.com/faustbrian/go-openapi/v2 v2.1.0 // indirect
	github.com/faustbrian/go-organization v0.0.0-20261221022016-c000548ea573 // indirect
	github.com/faustbrian/go-organization/postgres v0.0.0-20261221023109-a1d1212ad3c3 // indirect
	github.com/faustbrian/go-passkey v0.0.0-20261126062737-ca9ab84a0932 // indirect
	github.com/faustbrian/go-passkey/postgres v0.0.0-20261220083648-703b3d38b52b // indirect
	github.com/faustbrian/go-password/v2 v2.1.0 // indirect
	github.com/faustbrian/go-rate-limit/v2 v2.1.0 // indirect
	github.com/faustbrian/go-scim v0.0.0-20261220124038-10be1779dcf8 // indirect
	github.com/faustbrian/go-scim/organization v0.0.0-20261220063108-be418ef769e3 // indirect
	github.com/faustbrian/go-scim/postgres v0.0.0-20261220124447-9e0c6c662479 // indirect
	github.com/faustbrian/go-secret-envelope/v2 v2.0.3 // indirect
	github.com/faustbrian/go-sso v0.0.0-20261220142251-f1d165c4dc65 // indirect
	github.com/faustbrian/go-sso/domain-verification v0.0.0-20261114033730-562e61a62734 // indirect
	github.com/faustbrian/go-sso/oauth2 v0.0.0-20261220055900-40fa84126735 // indirect
	github.com/faustbrian/go-sso/oidc v0.0.0-20261220131601-d540d4a319de // indirect
	github.com/faustbrian/go-sso/postgres v0.0.0-20261220142427-82b72ff3f5b0 // indirect
	github.com/faustbrian/go-sso/saml v0.0.0-20261220120144-c9030c5362cb // indirect
	github.com/faustbrian/go-transactional-outbox/postgres/identity v0.0.0-20261221033407-7b82e3c62b23 // indirect
	github.com/faustbrian/go-transactional-outbox/v2 v2.1.2 // indirect
	github.com/faustbrian/go-webauthn v0.0.0-20261220043835-d68f8af7b419 // indirect
	github.com/faustbrian/go-webauthn/postgres v0.0.0-20261220073339-b9ef9a42e7a7 // indirect
	github.com/felixge/httpsnoop v1.1.0 // indirect
	github.com/go-jose/go-jose/v4 v4.1.9 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/pgx/v5 v5.13.0 // indirect
	github.com/jackc/puddle/v2 v2.2.4 // indirect
	github.com/knroy/go-xml/v2 v2.3.1 // indirect
	github.com/mfridman/interpolate v0.2.0 // indirect
	github.com/miekg/dns v1.1.73 // indirect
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
