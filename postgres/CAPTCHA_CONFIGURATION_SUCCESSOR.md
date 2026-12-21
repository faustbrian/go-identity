# Selected CAPTCHA configuration successor plan

`CommandPlan.CaptchaConfigurationSuccessor` explicitly selects one Kernel
configuration-only transition: revision **2 to 3**. The default is false and
preserves the original 1-to-2 plan encoding and admission behavior.

The selector requires the existing `CaptchaSiteConfigurationChangeRegistration`,
service-account record subject, `captcha_site` subject type, canonical configuration
event at index zero, exact predecessor/successor and original event ID. The
original typed command must carry `site.revision` as uint64 value 2 and its
original matching `site.event-id`. No new root operation, actor, event schema,
registration owner, outbox writer or provider behavior is introduced.

The selected durable plan uses
`identity-captcha-configuration-successor-2-to-3-v1`. The same existing feature
plan encoder/decoder retains its selection through the coordinator's frozen
declaration and native validator snapshot. Replacing its profile with legacy
v2 cannot make 2-to-3 valid; applying the selected profile to 1-to-2 is also
invalid. Legacy configuration plans retain their original bytes. Disablement
and secret rotation remain limited to their original 1-to-2 transitions.
Unrelated kernel-only plans reject this selector rather than omit it.
Selected journals require this Kernel reader; older readers are not expected
to understand the new opt-in profile.

The canonical outbox capability remains mandatory. The existing configuration
projector accepts only the actual participant receipt and original command:
event ID, tenant, site, command, actor and primary occurrence time are retained,
and the event contains predecessor 2 and aggregate revision 3. Hostnames,
provider configuration, secrets and tokens never enter its safe payload.

## Native ownership and current limit

This is a Kernel prerequisite, not a configuration management executor or an
authorization grant. The existing risk owner must still authenticate the
verifier configuration pair, enforce a configuration-only expected-hostname
change with unchanged site/provider/replay/key custody, fence the actual CAS,
and retain immutable prior transition evidence for later command recovery.
The Kernel sees the original typed command and commitments; it does not inspect
or reimplement provider configuration rules.

Current `risk/postgres` constructors, executor and storage still select the
initial transition. They do not gain successive revision behavior merely by
setting this plan selector. Native adoption must follow publication of this
Kernel contract and separately prove the selected ordinary synthetic 2-to-3
change and recovery of both original commands. Reference adoption remains
subsequent work. No PostgreSQL migration or provider invocation is part of
this prerequisite.
