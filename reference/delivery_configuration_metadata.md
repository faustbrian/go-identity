# Retained delivery configuration metadata

`FeatureSet.DeliveryConfigurationMetadata()` reads the composed graph's exact
retained `delivery/postgres.EnqueueService`. Its result uses the native
`ConfigurationMetadata` contract rather than a second configuration inventory.
It performs no database or provider operation, worker execution, initialization,
rendering or dependency probe, and remains available after the graph closes.

`Policies` contains every retained numeric delivery policy, sorted by version,
including policies not selected by a composed worker. Each policy reports its
version, attempt count, sender timeout, sender-instance concurrency, full-jitter
backoff ceilings and deduplication TTL. These are retained values, not the
original caller-owned configuration or assumed defaults. Policy slices and
their nested backoff slices are independent on every read.

`ProviderReceiptBytes` is the native owner's normalized signed callback body
budget. Zero means signed receipt callbacks are not selected, even if receipt
tracking is enabled; it is not an unlimited callback budget. A selected callback
with an omitted body limit reports the native owner's effective default.
No provider IDs, receipt keys, templates, messages, credentials, raw configuration
or delivery history are included.

The presence result is false for an absent feature graph, incomplete composition,
unselected delivery or an incomplete native owner. The result then has nil
policies and a zero callback budget; it does not invent a default policy. A
present policy with callback budget zero remains a valid observation.

To include the same configuration in an operator summary, select
`DiagnosticDeliveryConfiguration` through `NewDiagnosticsContext` and read
`DiagnosticsSummary.DeliveryConfiguration()`. An unselected section is absent.
Each accessor deep-copies both policy and backoff slices, including reads from
copies of the same summary. Cancellation or an expired deadline returns no
partial diagnostics result.

The per-policy `SenderConcurrency` ceiling is not the graph-wide sender ceiling.
Select `DiagnosticDeliveryWorkers` separately for `GraphSenderConcurrency`; the
existing worker metadata and its disabled/unavailable semantics are unchanged.
Neither observation establishes readiness, durable policy registration,
delivery permission or a delivery outcome. No endpoint is added.

See the [consumer examples](delivery_configuration_metadata_example_test.go) and
the [selected configuration summary](configuration_metadata.md).
