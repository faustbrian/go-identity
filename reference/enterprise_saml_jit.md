# Selected SP-initiated SAML first login

Configure the existing `EnterpriseSAML` registration, provisioned domain,
installed provider/mapping, browser start and ACS. Set `JIT` to an
`EnterpriseSAMLJITConfiguration` with an explicit `PolicyVersion` and the
tenant's actual `Address` parser and `Directory` comparison/retained identifier
key policy. The graph supplies its existing organization membership policy,
capacity limits, installed provider and mapping, and bounded `ClockSkew`.
Construction does not fetch metadata, create users or install schema.

The installed mapping must select `name_id`, an email attribute and a distinct
verification attribute. Only a separate signed boolean `true` and canonical
mailbox in the original approved domain permit creation. A signature is not
email verification; false, absent, null, wrong-type or foreign-domain claims
cannot create or link a user. An occupied mailbox is a collision, not linking
authority. Stable provider subject, original request/browser and exact native
provider/organization authority remain mandatory.

Nil `JIT` retains the ordinary linked-member profile. This selected profile
cannot be combined with `RoleSync` or `IDPInitiated`; it adds no route, role
sync policy or unsolicited login. No named provider driver is involved.

## Schema and disabling

Apply the normal Reference migration plan before exposing the selected graph.
It reuses the exact installed normalization, retirement and subject histories,
the shared OIDC/OAuth2 factor provenance prefix, then adds the published SAML
expansion, separate validation and offline index suffix in its own namespace.
Protocol-named predecessor storage enables no OIDC/OAuth2 runtime. Physical
readiness recognizes the native v3 CHECK without rewriting installed migration
checksums or collision guards. Online migration runners remain native options;
Reference's transactional command selects the existing offline sources.

After installation, disabling provisioning requires `JIT: nil` and
`RetainJITHistory: true`, retaining the SAML profile. This preserves installed
history/readiness but grants no first-login authority. Existing linked users
still use ordinary session admission; new subjects are refused.

## Atomic effects and outcomes

Reference only composes public `go-sso/postgres`'s selected `WithJIT`; it owns no
second creator, SQL mutation, journal or recovery engine. The original signed
SP callback's sole native Work creates the active identity and verified mapped
mailbox, exact provider link, ordinary member, known-empty SAML-provenance MFA,
policy authorities and normal session/audit/outbox. Denials withhold all normal
session/CSRF custody. Mailbox collisions retain native public conflict and
known not-committed outcome. Unknown remains unknown; only original coordinator
reconciliation can resolve it. Callback replay never creates another identity,
member or session and never reissues the original bearer/CSRF.

The dedicated synthetic HTTPS/PostgreSQL journey uses the established local
IdP signer, actual provider registration/activation, mapped signed claims and
an initially absent provider subject. It verifies claim/domain denials, exact
new graph, usable common session/member authority, original replay, and retained
linked-only restart. It is not third-party interoperability or a new IdP-init
profile. Native late-Work rollback and purpose fences remain covered by their
published owner tests.
