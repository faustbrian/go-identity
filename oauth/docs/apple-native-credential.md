# Native Apple ID-token proof

`NewAppleCredentialVerifier` selects only the Apple `id_token` mode required by
the `native-token-modes-v1` product contract. It is not Apple's hybrid browser
callback, a generic provider profile or complete native sign-in orchestration.
Go 1.27.0 or newer is required.

## Configuration and proof ownership

`AppleCredentialConfig.ClientID` is the exact trusted native application's
audience. Configuration never comes from the incoming token or request. The
issuer is fixed to `https://appleid.apple.com`; RS256 is the sole allowed JWS
algorithm. No issuer alias, extra trusted audience, algorithm, endpoint, scope,
client secret, redirect or exchange configuration exists. Construction performs
no I/O and snapshots configuration. The caller retains ownership of its trusted,
concurrent `SigningKeySet` and `Clock`; a key set must verify Apple signatures
and honor context. Verification may use that configured public-key acquisition
seam but calls no authorization, token, discovery or UserInfo endpoint itself.

Nil clock selects the system clock. Zero size, timeout and skew select 16KiB,
10 seconds and 60 seconds respectively. Configurable ranges match the existing
direct OIDC boundary: token size 256B..16KiB, timeout 1..30 seconds and positive
skew through five minutes. Existing strict `authentication/oidc` owns signature,
strict bounded token parsing, exact issuer/audience/authorized-party, nonce and
time verification; this package does not introduce another JWT engine.

`AppleCredential{IDToken: bytes}` borrows opaque mutable token bytes synchronously.
The caller must not mutate them during `Verify` and owns clearing its source.
Verification clears its private mutable copy on every return or panic and
retains no token after returning. Go cannot guarantee erasure of compiler or
runtime copies. Configuration, input, verifier and output diagnostics redact
their content and refuse JSON/text serialization. Failures discard upstream
key-source diagnostics and return no identity/client observation.

`AppleCredentialNonce{OriginalNonce: value}` must come from an already-admitted
trusted native initiating transaction. It uses the existing native canonical
32-byte unpadded base64url nonce contract, and verification compares its exact
value without hashing. Bind the exact nonce value supplied to Apple, not a
value selected from the inbound token or request. The verifier neither consumes
that nonce nor establishes transaction admission, one-use, origin or replay
authority; those remain with the native transaction owner.

## Result and refusal semantics

Successful `AppleCredentialIdentity` exposes only provider ID `apple`, the exact
Apple issuer, unchanged subject, exact configured and verified `ClientID`,
signed `iat`/`exp`, and `auth_time` only when explicitly present and valid. Token
issuance never substitutes for absent authentication time. Evidence expiry is
the original signed `exp`, without added clock skew. Verification rejects a
proof whose expiry has been reached by the final clock check. Consumers must
also cap their use by the original initiating transaction and local authority
lifetimes and recheck expiry before use; verification does not renew either.

Present `at_hash` or `c_hash`, including null and empty values, is rejected.
This separate direct mode has neither original access-token nor code bytes to
verify companion bindings. It must not pretend that absent companions were
validated. There is no token exchange, refresh token or granted-scope result.

Invalid configuration, nil/zero verifier, nil context, empty/oversized token or
missing/noncanonical original nonce returns `InvalidInput`. Invalid signed
proof returns `InvalidProof`. Cancellation or deadline returns `Unavailable`
and preserves `errors.Is` for the context cause. All failures return a zero
`AppleCredentialIdentity`. Calls are concurrency-safe with distinct borrowed
inputs; the immutable verifier has no secret or close operation.

This opaque result is not `ProviderIdentity` authorization-code exchange proof
and exposes no proxy-exchange metadata, arbitrary claims, email assertion,
scope grant, account-link or local session authority. Native signup, collision,
account policy, durable one-use admission, Remember policy and session issuance
remain separate owners. No catalog, runtime or HTTP capability is advertised.

## Source authority and qualification limits

The supplied source pins are Apple's
[OpenID discovery document](https://appleid.apple.com/.well-known/openid-configuration)
and [verification keys](https://appleid.apple.com/auth/keys), which agree on the
active RS256 ID-token algorithm. The prose label E256 in Apple's
[user-verification guidance](https://developer.apple.com/documentation/signinwithapple/verifying-a-user)
does not identify an additional advertised JWS algorithm and is not used to
broaden verification. That guidance supplies the nonce, issuer, intended client
and expiry checks. No nonce-hashing rule is inferred.

[OIDC Core section 3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation)
defines issuer/client/authorized-party, time and nonce validation; companion
hash validation is described in
[section 3.1.3.6](https://openid.net/specs/openid-connect-core-1_0.html#IDToken).
Synthetic signed tests exercise the local proof boundary, not live native
platform or Apple interoperability. This direct proof does not resolve or
change the separately unqualified Apple hybrid browser provider.
