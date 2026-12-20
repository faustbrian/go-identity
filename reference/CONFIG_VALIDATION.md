# Reference startup configuration validation

`reference.ValidateConfig(config, dependencies, features)` performs a direct,
offline validation of the typed `ReferenceConfig` against the same sealed
`FeatureSet` and borrowed dependencies that will be passed to `NewServer`.
It returns a redacted `ConfigValidationReport`, not a server or a copy of the
configuration.

```go
report := reference.ValidateConfig(config, dependencies, features)
if !report.Valid {
    logger.Warn("reference configuration rejected", "report", report)
    return
}
server, err := reference.NewServer(config, dependencies, features)
```

The report collects independent failures covering these existing input groups:

| Group | Rejected inputs |
| --- | --- |
| `selected_graph` / `deployment_profile` | Missing, foreign, closed or uncomposed graph, or a profile inconsistent with the selected graph. |
| `platform/bootstrap/enabled` / `migration/*` | Incompatible startup selection, migration lock or command-retention bounds. |
| `worker/*` | Invalid concurrency, lease or drain bounds. |
| `tenant/resolver` / `tenant/host_mapping` | Missing resolver or tenant mapping outside the retained graph. |
| `provider_configuration` | Invalid or unsupported selected provider configuration. |
| `identity/policy_set` | Invalid or incompatible required policy set. |
| `http/network` | Invalid network policy according to the native HTTP owner. |
| `server` | The actual selected feature or router construction rejected the remaining inputs. |

All failure codes have the prefix `identity.reference.` and suffix `/invalid`.
They are grouped, unique, sorted by code, and contain no configuration values,
identifiers, handles or errors from dependencies. Repeated validation of the
same stable inputs returns the same ordered report. `ConstructionChecked` is
false when an independent failure prevents attempting construction. Otherwise
the exact `NewServer` assembly is attempted and the first failure of a
dependent feature or router owner is reported as `server/invalid`. `Valid`
is true only if that construction succeeds.

Use the ordinary `NewServer` call to obtain the validated router and document.
Validation does not transfer resource ownership, invoke tenant or policy
callbacks, query dependencies, apply migrations, start workers, or establish
readiness. Do not mutate inputs concurrently with either operation.

This operation covers existing `ReferenceConfig` inputs and their selected
graph bindings. It does not generate or validate the complete external
configuration manifest, compute fingerprints, revalidate prior store,
provider or worker configurations, or validate arguments to specialized
`NewServerWith...` constructors. The group codes describe the existing typed
validation boundary, not generated per-field manifest metadata. For runtime
observations and compatibility use the separate readiness, diagnostics and
migration operations.
