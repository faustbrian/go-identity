# Selected localization diagnostics

Select `DiagnosticLocalizationConfiguration` in `NewDiagnosticsContext` and
read `result.Summary.LocalizationConfiguration()` after `ReferenceDiagnostics`.
The section delegates to the existing
`FeatureSet.LocalizationConfigurationMetadata()` owner: it reports the actual
retained catalog locales and default, not an assumed `en` or a request's
negotiated language. The first catalog need not be the default locale.

The presence result is false when the section was not selected or the composed
locale-preference owner is absent or incomplete. Its value then has an empty
default and nil locale list; it does not invent a fallback. A zero summary also
has no localization section. Every successful accessor read owns its locale
slice, including reads from copies of the same summary. Mutating a returned
slice cannot change the summary, the owner, or a later observation.

This opt-in direct read works before initialization and after closure. It uses
the existing diagnostics cancellation contract: cancellation or an expired
deadline returns no partial result. Selection order is immaterial, duplicate
or unknown selectors remain invalid, and all existing sections remain opt-in.

There is no new inventory, transport, endpoint, probe, rendering, preference
lookup or authentication behavior. The section contains no templates, raw
configuration, fallback chain, credentials or readiness decision. See the
[compiled consumer example](localization_diagnostics_example_test.go) and
[locale-owner contract](localization_configuration_metadata.md).
