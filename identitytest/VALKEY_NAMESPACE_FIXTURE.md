# Test-owned Valkey namespaces

`NewValkeyNamespaceFixture` allocates an independent synthetic namespace label
and registers a consumer-supplied cleanup callback on the owning `testing.TB`
before returning. It uses only the standard library and adds no module or
dependency. It opens no connection, creates no Valkey key or service and
accepts no credentials. Import it only from tests.

```go
namespace, err := identitytest.NewValkeyNamespaceFixture(t, time.Second,
    func(ctx context.Context, namespace string) error {
        return removeOnlyThisFixturesTrackedKeys(ctx, namespace)
    })
if err != nil {
    t.Fatal(err)
}
```

The callback must already have an explicit ownership strategy: delete only
exact keys tracked through the consumer's supported fixture operations, or
dispose of an exclusively owned service through its existing harness. It must
be safe if later setup stops after acquiring only some resources. Do not scan
for keys, reconstruct an adapter's private key format, flush shared state or
assume an adapter's transport close deletes its keys. An allocated namespace
is not a physical-key prefix or deletion authority.

Each call generates an `identitytest-valkey-` label with an independent random
suffix. There is no global counter, registry, test-name dependency or shared
mutable fixture. The compiling `ExampleNewValkeyNamespaceFixture` demonstrates
an explicitly tracked synthetic key collection while preserving another
fixture's data; it does not implement a Valkey adapter or contact a service.
The external-package tests execute the same tracked-key ownership boundary,
including partial consumer setup and parallel namespace allocation.

## Lifetime and failures

The owning test is the only cleanup lifecycle owner. Supply an explicit
positive timeout and a nonnil callback; invalid configuration returns
`ErrInvalidValkeyNamespaceFixture` without allocating a namespace or registering
cleanup. An already canceled owner returns its context error.

Cleanup receives the exact namespace and a fresh background context with the
supplied timeout. It remains usable after the owner's test context is canceled.
The callback runs synchronously through test cleanup, with no retry. Callback
error, panic or deadline expiry fails the owning test using a fixed diagnostic,
not the callback's error or panic text. The helper cancels the cleanup context
when the callback returns or panics.

The deadline is cooperative: the callback must honor its context, and the
helper cannot preempt a callback that ignores it. No detached goroutine hides
an unfinished cleanup. Pick a budget within the test process's remaining
lifetime; cleanup cannot survive forced process termination. Stop all fixture
writers before cleanup, synchronize captured tracking state and close any
transport only after the cleanup operation no longer needs it. The helper
cannot verify the ownership or correctness of arbitrary callback code.

## Native consumer step still required

After obtaining a separately leased disposable Valkey test service through the
existing native harness, wire the generated label into the native adapter's
public namespace configuration. Before fallible native setup, register a
callback using a supported exact-key tracking/deletion path, or teardown of
that exclusively owned service. If the adapter cannot expose the exact keys
through a supported public fixture path, do not infer them from private code;
use isolated-service teardown or leave that native cleanup profile unverified.

The native consumer must populate its own synthetic cache records, stop its
writers, execute cleanup under the bounded context, verify through supported
public operations that its records are absent, and verify an independent
fixture remains unaffected. Close the native adapter's transport separately.
No such native integration or physical deletion is claimed by this helper's
stdlib-only tests. No real credentials or services are exercised here.
