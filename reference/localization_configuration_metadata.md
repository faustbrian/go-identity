# Reference localization configuration metadata

`FeatureSet.LocalizationConfigurationMetadata()` is an opt-in, direct read of
the locale catalog and default retained by the composed locale-preference owner.
It returns detached values without I/O, callbacks, preference reads or rendering.
It remains available after the graph closes; it does not establish readiness.

`DefaultLocale` corresponds to the catalog's `i18n.default` row. Composition
validates the nonempty configured fallback chain through `i18n.NewConfiguredResolver`
and retains its first locale as the default. The metadata reports that actual
value, not an assumed `en` or a language negotiated for any particular request.
A caller can explicitly supply another supported default during resolution;
this read does not describe that request-specific override.

`Locales` corresponds to `i18n.locales`. It comes from `CatalogStore.Locales()`
on the exact store passed to the existing resolver, not from caller-owned
construction input. Tags are canonical and retain catalog construction order;
the first catalog need not be the default locale. Each read returns an independent
slice, so callers cannot change the owner or another observation.

A false presence result means the feature handle, completed composition, or
locale-preference owner is absent or incomplete, including an absent catalog
snapshot. The result then has an empty default and nil locale list; it does not
imply a universal fallback. A selected valid catalog is nonempty. A true result
reports the actual locale list and default even when no HTTP locale-preference
endpoint was selected.

This accessor does not report the fallback chain, delivery-template languages,
catalog versions, message/template identifiers or content, user preferences,
cookie settings, session authority or credentials. The optional
[localization diagnostics section](localization_diagnostics.md) exposes the
same retained values; neither is a complete configuration manifest.

See the compiled [consumer example](localization_configuration_metadata_example_test.go)
for handling selected and absent owners without inventing a default.
