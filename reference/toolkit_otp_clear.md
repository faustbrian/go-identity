# Native OTP-capture clearing boundary

This direct test-only toolkit operation has no HTTP surface or production route.
Reference must not import `identitytest`. A native queue retains the message's
purpose in its existing authenticated immutable intent binding; its claim
projects that same value into the additive typed `Attempt.MessagePurpose` field.
No schema, SQL query, envelope format or lifecycle authority changes are needed.
An old/custom attempt with no provenance remains valid but unclassified, so
clearing preserves it rather than inferring OTP from its content.

An owning integration test uses the real native queue/worker and the original
`delivery.CaptureSender` returned by `identitytest.OTPCapture.Sender()` in
explicit non-production mode. Production service/worker construction continues
to reject that native capture. See [the helper usage](../identitytest/OTP_CLEAR.md).

## Focused proof

The real PostgreSQL test
`TestDurableAttemptProjectsAuthenticatedMessagePurpose` installs the existing
native fixture history in its own disposable database, persists original bound
OTP and non-OTP intents, then claims and captures them through the native owner.
It checks exact purpose handoff, selective removal and unchanged worker
completion. Its RED state reproduces the previous missing purpose projection;
its GREEN state adds only the projection from the authenticated original intent.

With a task-owned PostgreSQL18 UTF-8 loopback cluster, user `postgres`, trust
authentication and bootstrap database `identity_test`, run from delivery/postgres:

```sh
IDENTITY_TEST_POSTGRES_DSN='host=127.0.0.1 port=<owned-port> user=postgres dbname=identity_test sslmode=disable' \
go test -p 1 -tags=integration -run '^TestDurableAttemptProjectsAuthenticatedMessagePurpose$' -count=1 .
```

The public external-package `identitytest` tests exercise two independently
owned native captures, an exact-instance-ID denial, main clearing, non-OTP
preservation, cancellation, empty repeat and test cleanup. They use the actual
native capture, not a mock authentication/store authority. Core capture tests
also cover every registered purpose, unknown/unclassified preservation, memory
budget recovery and concurrent native Send/ClearOTP behavior.

## Public module order

Publish the delivery module's additive typed metadata/capture API first. Pin
delivery/postgres and identitytest to that public revision before standalone
verification/publication; identitytest's delivery dependency becomes direct.
Consumers that use Reference's native delivery graph also need its public
delivery/postgres pin to include the new claim projection. A temporary local
workspace is development evidence, not proof that old public module pins already
provide the operation. No permanent replace directives or private imports apply.

This is one additional toolkit profile, not W2 completion or W3 qualification.
No generic store reset, conformance harness, factory deletion or persisted OTP
mutation is introduced.
