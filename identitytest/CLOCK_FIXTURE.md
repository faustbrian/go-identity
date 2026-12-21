# Deterministic service time

`NewClockFixture(t, start)` returns the actual
`github.com/faustbrian/go-clock/manual.Clock` at an explicit timestamp. Every
call creates independent state. Test cleanup closes that clock, releases
scheduled work and wakes sleepers; an earlier explicit `Close` is safe.

Inject the returned value into the service's existing `Clock` configuration:

```go
start := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
clock, err := identitytest.NewClockFixture(t, start)
if err != nil {
    t.Fatal(err)
}
config := identity.UserQueryConfig{Clock: clock /* other required policy fields */}
_ = config
clocktest.Advance(t, clock, time.Minute)
if !clock.Now().Equal(start.Add(time.Minute)) {
    t.Fatal("unexpected service time")
}
```

`clocktest` is `github.com/faustbrian/go-clock/clocktest`; its `Advance` waits
for synchronously triggered clock work and reports errors through the test.
It does not join application goroutines: callers must cancel and join those
they start. Use separate fixture construction inside each parallel scenario;
do not share a parent clock if independent time is required.

`clock_fixture_test.go` includes an external-package public `UserQueryService`
consumer that samples the exact initial and advanced time at authorization,
allowing a read before expiry and preserving native denial without another
storage read at expiry. The other tests cover the
timer boundary, canceled sleep, cleanup, and independent parallel ownership.

Advancement changes only this injected clock. It does not change `time.Now`,
context deadlines, another process's Reference server, or service configurations
that were given a different clock. Zero start time is preserved, not defaulted;
services requiring a nonzero timestamp must be given one.
