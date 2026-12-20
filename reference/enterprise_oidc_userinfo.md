# Optional enterprise OIDC UserInfo

Enterprise OIDC remains opt-in. Within its existing static native login profile,
select a trusted `sso.OIDCUserInfoPolicy` only when the configured provider must
supply mapped scalar observations omitted from its signed ID token:

```go
policy, err := sso.NewOIDCUserInfoPolicy(sso.OIDCUserInfoPolicySpec{
    Endpoint: "https://issuer.example/userinfo",
    Method: "GET",
    Claims: []string{"work_mail", "verified_work_mail"},
})
if err != nil {
    return err
}
config.EnterpriseOIDC.Login.Profiles[0].UserInfo = policy
```

The provider's installed attribute mapping must select these exact names. The
endpoint must share its exact HTTPS issuer origin. Reference forwards the
original retained policy to the selected start/callback adapter; browser input,
discovery and callback parameters cannot choose it. No UserInfo selection or new
bootstrap dependency is installed when the policy is zero.

Only absent mapped scalars may be filled. Signed subject equality is mandatory;
existing null/false/empty/value observations cannot be replaced. The closed JSON
document admits only `sub` and selected scalar names, with distinct UserInfo
attribute provenance. Mismatch, unknown fields, conflicts and unavailability
withhold token handoff and local session issuance; the original callback must be
reconciled, not exchanged again. There are no redirects, ambient cookies,
automatic retries or live provider discovery.

The original validated identity and its policy-only observations remain signed
ID-token evidence. This profile does not make UserInfo a JIT, role or local
authorization source. It adds no vendor driver, identity engine, route or
migration. Existing original tenant/provider/subject, nonce, PKCE, scopes,
credential generation and atomic one-use session custody remain native.
