# Selected generic enterprise OAuth2 first login

Keep the existing `EnterpriseOAuth2` provider, route, mapping, native directory,
organization and MFA/session graph. Set `EnterpriseOAuth2.JIT` explicitly to
`EnterpriseOAuth2JITConfiguration` with the tenant's existing email parser,
`SSOOAuth2JITDomainConfig` comparison/retirement settings and a positive policy
version. The graph derives the exact installed organization/provider/mapping
and existing membership policy version/capacities. No claim may choose them.
Construction does not contact the provider or provision an identity.

The provider's original native registration must select
`OAuthEmailBooleanClaim`, the exact configured stable subject claim, a mapped
mailbox and a distinct boolean verification claim. The callback admits only a
verified mapped mailbox whose canonical domain equals the original verified
routed domain. It never substitutes an OIDC ID token, fallback email, string
`"true"`, suffix-domain match, email linking or retired-account reactivation.
Existing linked members retain the ordinary callback without new membership.

The selected copy uses public `ProviderOAuth2LoginCompletionService.WithJIT`
on the existing standalone-adapter callback owner. The original command and
Work retain identity creation, explicit OAuth2 receipt, ordinary membership,
initial-factor provenance, authorization, session/cookie/CSRF, encrypted token
vault, audit and lifecycle effects. Replay does not repeat exchange/creation
or disclose a historical session; later failure rolls back provisional effects.
No additional endpoint or raw native-owner handle is exposed.

## Install before selecting callbacks

Use the graph's normal native migration plan/apply flow before initializing
the selected runtime. Reuse the installed forward-only shared histories:

| Namespace | Required native history |
| --- | --- |
| `identity_registration` | Existing identifier retirement at 1600; preserve any signup suffix. |
| `identity_username_kernel` | Existing normalization at 1800. |
| `identity_enterprise_oidc_jit_directory` | Existing retired-subject index at 1850. |
| `identity_enterprise_oidc_jit_factors` | Unchanged shared MFA provenance steps 2–4. |
| `identity_enterprise_oauth2_jit_factors` | Native OAuth2 provenance expansion, validation and uniqueness at 5–7. |

The OIDC-named shared histories are storage prerequisites, not OIDC runtime
selection. Co-selected OIDC JIT/linking reuses them once without rewritten
checksums. The separate OAuth2 suffix preserves the native owner and explicit
callback purpose `identity.sso.oauth-callback`. No new custom SQL is added.

Reference's transactional migration command deliberately selects the native
offline index forms. Schedule quiescent writers and a bounded migration window
before activation: ordinary unique-index construction can block writes until
the transaction ends. Keep the chosen identities/checksums fixed; do not swap
an installed online source into this offline history or rename its allocation.
Existing separately managed installations need compatible existing history;
this profile does not adopt unmanaged tables or invent replacement receipts.

Nil `JIT` remains linked-only. After installation, keep the OAuth2 login
configuration and set `RetainJITHistory=true` when disabling `JIT`; this retains
shared and explicit provenance history without enabling first-login creation.
Keep that flag while the installed schema remains. HTTP start/callback exposure
is still selected independently by the existing `HTTPEnterpriseOAuth2` config.

This consumer selects no named provider driver, role synchronization or role
snapshot writer. The dedicated synthetic PostgreSQL/loopback HTTPS fixture
exercises the original linked graph, populated-history upgrade, ordinary new
member, session read/logout, denial/replay and retained-only shutdown of JIT.
It uses no real provider accounts, credentials or external services.
