# Reference deployment diagnostics

`(*Server).ReferenceDiagnostics` provides a direct, read-only snapshot for an
operator who already owns a constructed Reference server. It adds no HTTP
endpoint, policy, probe, connection or worker.

Choose one or both diagnostic selectors with `NewDiagnosticsContext`:

| Selector | Detached metadata |
| --- | --- |
| `DiagnosticDeployment` | Selected PostgreSQL-only or PostgreSQL-with-Valkey profile, validated HTTP handler timeout and effective probe time budget. |
| `DiagnosticStartupLifecycle` | Starting, initialized or stopped; this is the existing server startup state, not native readiness or evidence that a listener is bound. |

Use the typed accessors on the returned summary. Unselected sections are
absent and are never filled by inference.

```go
selection, err := reference.NewDiagnosticsContext(
    reference.DiagnosticDeployment,
    reference.DiagnosticStartupLifecycle,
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
```

The handler timeout reports the configured, validated HTTP router limit; the
separate probe budget remains capped at two seconds. A shorter inbound deadline
can still bound an individual request.

The snapshot contains no endpoint, connection string, tenant/provider
identifier, credential, policy internals, secret handle or free-form value.
It reads only the selected deployment metadata and the existing in-memory
startup lifecycle, without dependency I/O or callbacks. Unknown, repeated or
empty selectors are invalid. Cancellation or an expired deadline returns no
partial summary. A previously constructed server can report its stopped
state after shutdown, without opening any resource again.

This profile does not validate or export the complete effective configuration,
compute a configuration fingerprint, inspect migration history, or establish
dependency or application readiness. Use the existing migration check and
readiness operations for those separate observations; do not treat this
summary as admission authority or a successful startup health check.
