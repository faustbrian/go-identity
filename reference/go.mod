module github.com/faustbrian/go-identity/reference

go 1.27.0

require (
	github.com/coreos/go-oidc/v3 v3.21.0
	github.com/faustbrian/go-audit v1.0.0
	github.com/faustbrian/go-audit/postgres v1.1.1-0.20261130014101-0b32cd90ece8
	github.com/faustbrian/go-authentication/v2 v2.0.2-0.20261015052822-d9f5132c7f68
	github.com/faustbrian/go-authorization/v3 v3.0.1-0.20261015052455-a55bbebb1060
	github.com/faustbrian/go-capability/postgres/identity v0.0.0-20261129015601-54a20d560ae1
	github.com/faustbrian/go-capability/v2 v2.0.2-0.20261015044219-caab644d2fec
	github.com/faustbrian/go-clock v1.2.0
	github.com/faustbrian/go-http-client/v2 v2.1.0
	github.com/faustbrian/go-identifier/v2 v2.0.3-0.20261015083104-9892f17723c0
	github.com/faustbrian/go-identity v0.0.0-20261129092312-f370cdad9923
	github.com/faustbrian/go-identity/anonymous v0.0.0-20261023043948-50a36bd23473
	github.com/faustbrian/go-identity/anonymous/postgres v0.0.0-20261023055944-d2f004fd7b32
	github.com/faustbrian/go-identity/apikey v0.0.0-20261113140858-14b809c958f7
	github.com/faustbrian/go-identity/apikey/postgres v0.0.0-20261029125337-cdf551ebe813
	github.com/faustbrian/go-identity/delivery v0.0.0-20261015061706-1f0b46ab1053
	github.com/faustbrian/go-identity/delivery/postgres v0.0.0-20261015104034-f16881100907
	github.com/faustbrian/go-identity/email v0.0.0-20261018110349-e38aa409e7d8
	github.com/faustbrian/go-identity/http v0.0.0-20261129230646-1151215356fc
	github.com/faustbrian/go-identity/http/anonymous v0.0.0-20261021120851-ab3f4a286f93
	github.com/faustbrian/go-identity/http/apikey v0.0.0-20261029135707-3291fee4a90f
	github.com/faustbrian/go-identity/http/email v0.0.0-20261018014422-615ac00e2231
	github.com/faustbrian/go-identity/http/impersonation v0.0.0-20261128142523-f70a3e932f12
	github.com/faustbrian/go-identity/http/magiclink v0.0.0-20261015110443-ed660e780fdc
	github.com/faustbrian/go-identity/http/mfa v0.0.0-20261025150519-83149c8dcdf6
	github.com/faustbrian/go-identity/http/oauth v0.0.0-20261127041615-8560ec14797c
	github.com/faustbrian/go-identity/http/oauthserver v0.0.0-20261129181210-130b361dad8b
	github.com/faustbrian/go-identity/http/organization v0.0.0-20261129230855-3d9d00011747
	github.com/faustbrian/go-identity/http/otp v0.0.0-20261019052145-b88e7097fe0f
	github.com/faustbrian/go-identity/http/passkey v0.0.0-20261025150519-83149c8dcdf6
	github.com/faustbrian/go-identity/http/password v0.0.0-20261130044137-d1a47455bd81
	github.com/faustbrian/go-identity/http/phone v0.0.0-20261020215928-da005d59c806
	github.com/faustbrian/go-identity/http/scim v0.0.0-20261130062950-635c1766619c
	github.com/faustbrian/go-identity/http/session v0.0.0-20261129173220-6f81c1ebffb5
	github.com/faustbrian/go-identity/http/sso v0.0.0-20261124151127-a3d59f97169b
	github.com/faustbrian/go-identity/i18n v0.0.0-20261126141413-e236c3ee150e
	github.com/faustbrian/go-identity/impersonation v0.0.0-20261128155843-60caf4fd75ab
	github.com/faustbrian/go-identity/impersonation/postgres v0.0.0-20261128161643-9c895030636a
	github.com/faustbrian/go-identity/magiclink v0.0.0-20261015110443-ed660e780fdc
	github.com/faustbrian/go-identity/magiclink/postgres v0.0.0-20261015113658-456332dee9d2
	github.com/faustbrian/go-identity/mfa v0.0.0-20261025081547-dcd89dfc3e34
	github.com/faustbrian/go-identity/mfa/postgres v0.0.0-20261128175317-e7e536404d20
	github.com/faustbrian/go-identity/oauth v0.0.0-20261127054005-4f4c9ad64628
	github.com/faustbrian/go-identity/oauth/onetap v0.0.0-20261127001245-ba11059f5f13
	github.com/faustbrian/go-identity/oauth/postgres v0.0.0-20261128043111-a8b4af52d6b4
	github.com/faustbrian/go-identity/oauth/providers v0.0.0-20261126135002-a348d77d3a7d
	github.com/faustbrian/go-identity/oauth/proxy v0.0.0-20261127040344-2e5e19bf1b03
	github.com/faustbrian/go-identity/otp v0.0.0-20261023111815-6bc180019089
	github.com/faustbrian/go-identity/otp/postgres v0.0.0-20261023131125-38648609fbb6
	github.com/faustbrian/go-identity/password v0.0.0-20261130043506-e3e63110b1fe
	github.com/faustbrian/go-identity/password/postgres v0.0.0-20261130043912-dabe796caa65
	github.com/faustbrian/go-identity/phone v0.0.0-20261020215141-387cc56b91f6
	github.com/faustbrian/go-identity/postgres v0.0.0-20261130040446-65226dc48683
	github.com/faustbrian/go-identity/risk v0.0.0-20261130045019-8181dcce8e89
	github.com/faustbrian/go-identity/risk/captcha v0.0.0-20261018051421-b43abdfb9848
	github.com/faustbrian/go-identity/risk/captcha/captchafox v0.0.0-20261018053946-911f26167e09
	github.com/faustbrian/go-identity/risk/captcha/hcaptcha v0.0.0-20261018045605-cb04798ac2bf
	github.com/faustbrian/go-identity/risk/captcha/recaptcha v0.0.0-20261018041037-21458eea2245
	github.com/faustbrian/go-identity/risk/captcha/turnstile v0.0.0-20261018035337-d10a829f89b5
	github.com/faustbrian/go-identity/risk/hibp v0.0.0-20261026030542-4e0bab3755d5
	github.com/faustbrian/go-identity/risk/postgres v0.0.0-20261130034939-ee6dfa82ce89
	github.com/faustbrian/go-identity/risk/valkey v0.0.0-20261015094324-5d5bf8236eb3
	github.com/faustbrian/go-identity/session v0.0.0-20261129020938-b9709c9934d6
	github.com/faustbrian/go-identity/session/postgres v0.0.0-20261129165146-141ac42a1bba
	github.com/faustbrian/go-identity/session/valkey v0.0.0-20261129104350-bfe2168abd98
	github.com/faustbrian/go-identity/username v0.0.0-20261018153841-d825f044ef94
	github.com/faustbrian/go-migrations/v3 v3.1.1-0.20261015110643-ca105f265cfc
	github.com/faustbrian/go-oauth-server v0.0.0-20261129180705-6d32210275c5
	github.com/faustbrian/go-oauth-server/device v0.0.0-20261109235233-d58912788557
	github.com/faustbrian/go-oauth-server/postgres v0.0.0-20261109235233-d58912788557
	github.com/faustbrian/go-openapi/v2 v2.0.3-0.20261015044355-77bfaaffc820
	github.com/faustbrian/go-organization v0.0.0-20261129163231-c4559eca6f0c
	github.com/faustbrian/go-organization/postgres v0.0.0-20261129163231-c4559eca6f0c
	github.com/faustbrian/go-passkey v0.0.0-20261025074150-30bf01583c86
	github.com/faustbrian/go-passkey/postgres v0.0.0-20261025200953-935ddaffedb1
	github.com/faustbrian/go-password/v2 v2.0.2-0.20261015050515-4eb0fefa60ff
	github.com/faustbrian/go-postgres v1.1.1-0.20260912090843-61261695bcc7
	github.com/faustbrian/go-rate-limit/v2 v2.0.1-0.20261015090634-0ebce3975fe1
	github.com/faustbrian/go-scim v0.0.0-20261130061111-5761e01ed273
	github.com/faustbrian/go-scim/organization v0.0.0-20261125045503-4dffc1be962c
	github.com/faustbrian/go-scim/postgres v0.0.0-20261130070101-bbb8934fa6a3
	github.com/faustbrian/go-secret-envelope/v2 v2.0.1
	github.com/faustbrian/go-sso v0.0.0-20261129045559-79805179f547
	github.com/faustbrian/go-sso/oauth2 v0.0.0-20261122223739-e37b8cc451db
	github.com/faustbrian/go-sso/oidc v0.0.0-20261123000546-023dd34bb0c7
	github.com/faustbrian/go-sso/postgres v0.0.0-20261130012707-b851ca25b0c2
	github.com/faustbrian/go-sso/saml v0.0.0-20261124105739-9ee486c62479
	github.com/faustbrian/go-transactional-outbox/postgres/identity v0.0.0-20261026011803-e03d6969b19b
	github.com/faustbrian/go-transactional-outbox/v2 v2.1.1-0.20261022172917-6ed5e0861542
	github.com/faustbrian/go-webauthn v0.0.0-20261020074004-ed89b240ab20
	github.com/faustbrian/go-webauthn/postgres v0.0.0-20261024120438-4801d794c5dc
	github.com/jackc/pgx/v5 v5.11.0
	github.com/knroy/go-xml/v2 v2.3.1
)

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/dlclark/regexp2/v2 v2.8.2 // indirect
	github.com/faustbrian/go-authentication v1.0.0 // indirect
	github.com/faustbrian/go-authentication/oidc v1.0.1 // indirect
	github.com/faustbrian/go-authentication/oidc/v2 v2.0.1-0.20261113095502-c3c7b7cba8f4 // indirect
	github.com/faustbrian/go-authentication/v3 v3.0.0 // indirect
	github.com/faustbrian/go-circuit-breaker v1.0.1 // indirect
	github.com/faustbrian/go-http-middleware/v2 v2.0.2-0.20261014105810-969bbbf00668 // indirect
	github.com/faustbrian/go-json-schema/v2 v2.0.0 // indirect
	github.com/faustbrian/go-migrations/v2 v2.0.0 // indirect
	github.com/felixge/httpsnoop v1.1.0 // indirect
	github.com/go-jose/go-jose/v4 v4.1.4 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.2 // indirect
	github.com/mfridman/interpolate v0.0.2 // indirect
	github.com/nyaruka/phonenumbers/v2 v2.0.14 // indirect
	github.com/pressly/goose/v3 v3.28.0 // indirect
	github.com/sethvargo/go-retry v0.4.0 // indirect
	github.com/valkey-io/valkey-go v1.0.78 // indirect
	go.opentelemetry.io/otel v1.47.0 // indirect
	go.opentelemetry.io/otel/metric v1.47.0 // indirect
	go.opentelemetry.io/otel/trace v1.47.0 // indirect
	go.uber.org/multierr v1.11.0 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/crypto v0.57.0 // indirect
	golang.org/x/net v0.60.0 // indirect
	golang.org/x/oauth2 v0.37.0 // indirect
	golang.org/x/sync v0.23.0 // indirect
	golang.org/x/sys v0.48.0 // indirect
	golang.org/x/text v0.42.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)
