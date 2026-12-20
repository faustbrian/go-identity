# Selected HIBP configuration transition

`HIBPConfigurationChangeRegistration` is the exact record-scoped native feature
for `identity.risk.hibp-configuration-change`. The HIBP native participant owns
the existing provisioned `hibp_configuration` profile; the Kernel does not own
provider configuration, cache clearing or another authorization epoch.

The original Work projects `hibp.configuration_changed.v1` only from the
authenticated retained command, actual native before/after receipt and primary
transaction time. Its closed payload contains only `hibp_configured=true` and
the positive predecessor. It never includes settings, a configuration digest,
endpoint, credential, candidate or provider response. The canonical writer must
advertise this exact schema; a legacy writer cannot substitute.

Recovery retains original command/event identity and the original causal
aggregate versions. Recovering a historical event is not current permission
to screen with an old Client or clear the current cache. Existing creation,
site, CAPTCHA configuration/secret, risk epoch and HIBP reset arms keep their
original authority and reject known reciprocal payload markers at every minor.
