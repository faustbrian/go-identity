# Selected active SAML metadata refresh

`NewEnterpriseSAMLMetadataRefresh` adapts the existing organization-bound
`go-sso/postgres.ProviderCredentialsService`; it does not create another provider,
transaction journal, authorization owner, or network fetcher. Ordinary static
imports and disabled-provider credential rotation are unchanged.

Select an immutable `EnterpriseSAMLConfiguration`, the existing concrete native
credential owner, and an independently configured
`postgres.SAMLMetadataRefreshApproval`. The approval pins one exact document,
provider, and predecessor version. Do not construct approval from incoming
requests or from the digest of newly fetched metadata. The encrypted
`sso.SAMLIDPMetadataReference` carries bounded local document bytes and their
authenticated context; its caller-supplied digest is not approval.

Call `Refresh` with the original native request. Native parsing verifies the
approved document, exact installed entity and Redirect endpoint, certificate
overlap, current authorization and version, and active provider proof under its
existing atomic owner. It preserves the SP credential generation and original
proof scope, issuance, and expiry. Live predecessor SP transactions or installed
IdP confirmations cause the native known-busy refusal before admission; complete
that custody and resubmit the same original request. A post-admission unknown
outcome instead requires the existing owner's recovery with the original
request; it is not rollback or permission to create another command.

`Refresh` returns a non-nil successor configuration only after an actual native
committed or recovered completion. Denial, in-progress, unknown, and error
outcomes return nil and retain the native result/error. There is no public
receipt-to-successor API and no caller-provided substitute for the concrete
native owner.

The successor changes only `Profile.ProviderVersion`, using the actual committed
version. The original configuration and running graph remain unchanged; nested
SP/IdP/logout references are retained and must remain immutable. Replace
`StoreConfiguration.EnterpriseSAML` with the returned configuration, recompose
through the ordinary `ComposeStores`, `ComposeProviders`, `ComposeWorkers`,
`ComposeFeatures`, and `NewServer` path, then publish the complete successor
handler through the application's existing publication owner. Keep the original
graph selected until completion is confirmed; native commit alone does not
hot-swap it. A recovered result describes historical installation, not an
unbounded lease on the latest provider version.

No additional endpoint, configuration flag, named provider driver, migration,
background refresher, or network access is selected. HTTP origin, original
SameSite=None exact-path SAML correlation custody, and ordinary session-cookie
policy remain unchanged.

The focused unit profile refuses unconfirmed outcomes and preserves the original
configuration. `TestReferencePostgresEnterpriseSAMLMetadataRefresh` uses synthetic
independently pinned overlapping local metadata, rejects request-derived approval
and a foreign selected version, obtains the actual native commit and original
request recovery, refuses a new old-version command, and publishes the recovered
successor through ordinary graph composition before real SP- and IdP-initiated
signed login with the successor certificate.
