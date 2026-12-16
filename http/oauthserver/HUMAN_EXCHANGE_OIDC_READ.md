# Confidential human-exchange OIDC reads

Select `NewHumanExchangeOIDCReadFeature(ctx, config)` explicitly for an issuer
that already composes native confidential code/S256, refresh and restricted
human opaque-access RFC 8693 exchange. Pass the actual native OIDC child as
`config.Service` and the mounted matching protocol features as
`config.ProtocolFeatures`, including their dependencies. The corresponding
token sibling is produced by `NewFeatureWithConfidentialCodeAndHumanExchange`
or `NewFeatureWithHumanAuthorizationAndExchange`, not the generic token feature.

This selection retains the native discovery document and uses the existing
JWKS and bearer-only UserInfo handlers and admission owners. It requires the
canonical endpoints on the actual HTTPS issuer authority, default subjects,
exactly the `openid` child scope, Basic client authentication and exactly the
three selected grants. No new credential channel, token implementation,
public-client mode, pairwise subjects, claim profile or logout is selected.

The original OIDC read constructors keep their existing code/refresh-only
selection. Reference must choose this constructor only alongside its explicitly
enabled confidential human-exchange protocol profile.
