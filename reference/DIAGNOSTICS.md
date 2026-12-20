# Reference deployment diagnostics

`(*Server).ReferenceDiagnostics` provides a direct, read-only snapshot for an
operator who already owns a constructed Reference server. It adds no HTTP
endpoint, policy, probe, connection or worker.

Choose any nonempty subset of diagnostic selectors with `NewDiagnosticsContext`:

| Selector | Detached metadata |
| --- | --- |
| `DiagnosticDeployment` | Selected PostgreSQL-only or PostgreSQL-with-Valkey profile, validated HTTP handler timeout and effective probe time budget. |
| `DiagnosticStartupLifecycle` | Starting, initialized or stopped; this is the existing server startup state, not native readiness or evidence that a listener is bound. |
| `DiagnosticMigration` | The no-automatic-apply startup policy, migration operation timeout and, when explicit offline Apply is selected, its effective lock and cleanup timeouts. |

Use the typed accessors on the returned summary. Unselected sections are
absent and are never filled by inference.

```go
selection, err := reference.NewDiagnosticsContext(
    reference.DiagnosticDeployment,
    reference.DiagnosticStartupLifecycle,
    reference.DiagnosticMigration,
)
if err != nil {
    return err
}
result, err := server.ReferenceDiagnostics(ctx, reference.ReferenceDiagnosticsRequest{
    Context: selection,
})
if err != nil {
    return err
}
if deployment, present := result.Summary.Deployment(); present {
    logger.Info("reference deployment", "profile", deployment.Profile,
        "handler_timeout", deployment.HandlerTimeout, "probe_budget", deployment.ProbeBudget)
}
if lifecycle, present := result.Summary.Lifecycle(); present {
    logger.Info("reference startup lifecycle", "state", lifecycle)
}
if migration, present := result.Summary.Migration(); present {
    logger.Info("reference migration policy", "policy", migration)
}
```

The handler timeout reports the configured, validated HTTP router limit; the
separate probe budget remains capped at two seconds. A shorter inbound deadline
can still bound an individual request.

Migration diagnostics report the operation budget retained by the sealed store
graph. When explicit offline Apply is selected, the reported lock timeout is
its normalized value (including the existing 30-second default) and the
cleanup timeout is its independently validated budget. Both Apply-specific
durations are zero when Apply is unselected. The server never applies on
startup; this does not assert that a startup migration check has run. The
server's legacy validation-only migration lock and command retention inputs
are not effective execution limits and are not reported as such.

The snapshot contains no endpoint, connection string, tenant/provider
identifier, credential, policy internals, secret handle or free-form value.
It reads only the selected deployment and migration metadata and the existing
in-memory startup lifecycle, without dependency I/O or callbacks. Unknown,
repeated or empty selectors are invalid. Cancellation or an expired deadline
returns no partial summary. A previously constructed server can report its stopped
state after shutdown, without opening any resource again.

The composed `WorkerSet.DeliveryMetadata()` reports whether delivery is selected
and the graph-wide sender concurrency ceiling. The presence boolean distinguishes
an uncomposed worker graph from a graph composed with delivery disabled. This is
configuration metadata, not worker readiness, slot occupancy, or the effective
limits of individual delivery policies.

`StoreSet.PostgreSQLMetadata()` reports the actual retained pool's configured
open-connection ceiling when it is within the Reference bounds. It does not
report connection occupancy, idle limits or timeouts, acquire a connection,
or establish database readiness.

This profile does not validate or export the complete effective configuration,
compute a configuration fingerprint, inspect migration history, or establish
dependency or application readiness. Use the existing migration check and
readiness operations for those separate observations; do not treat this
summary as admission authority or a successful startup health check.
