# Preference lifecycle contribution

`PreferenceLifecycleContributor` is the consumer-owned storage-neutral port for
the existing export, anonymization and deletion owners. It does not authorize
workers or introduce another lifecycle journal. `PreferenceLifecycleCommand`
selects exactly one operation; `PreferenceLifecycleResult.ValidateFor` rejects
changed command bindings, mixed output and incomplete completion evidence.

## Native dispatch

`i18n/postgres.PreferenceExportCutContributor.ReadPrivacyExportJournal` dispatches
an export command through the port during its existing native journal callback.
Its invocation-scoped adapter checks the original borrowed Work, registered
contributor identity and authenticated snapshot digest. It reproduces the exact
retained cut, validates the complete fragment and stages only the canonical
locale, preference version, notice version and preference-update checkpoint.
The result carries metadata, not content or publication authority. Absence is
the exact empty `not-applicable` fragment, never a missing-read fallback.

`UserAnonymizePreferenceContributor` and `DeletionPreferenceContributor` each
implement the same port for only their own operation. Their existing primary
admission lock authenticates the original committed command, manifest, subject,
cascade, generation, contract, retention policy and privacy epoch. The submitted
expected preference version must equal the actual original durable cut, both
before committing initial effects and when reading a retained completion.
Zero is accepted only when the owner proves absence. A changed expected version
rolls back all staged effects. The ordinary `Contribute` APIs remain compatible.

Erase-all does not accept or retain raw locale/notice assertions. The native
original version identifies the stored preference whose canonical locale/notice
was admitted by the preference writer. Erasing all current and historical locale
payloads does not depend on a caller's claimed rendering or notice. After erase,
absence and retries cannot reconstruct those fields; preserving them in another
command journal would defeat erasure. The retained prior version, checkpoint,
original command, epoch and authenticated receipt remain the binding, not a
second copy of personal data.

Holds return `pending` without effects or acknowledgement. Bounded partial
batches commit progress only. The final mutation and sole acknowledgement
commit atomically. An uncertain commit returns `outcome-unknown` without an
acknowledgement; reconcile through the original owner's `Status` or exact
command retry. Results never grant account closure. In particular, deletion's
separate native completion/application guard is unchanged.

## Reference

The already opt-in `UserAnonymizationLocalePreferenceWorker` additionally exposes
the exact consumer-owned method after successful graph startup. It admits only
anonymization and delegates to the same native owner. The existing native export
callback is used by Reference export; the dedicated deletion consumer composes
with the existing deletion completion source. No route, background worker,
cookie/cache authority or alternate privacy configuration is introduced.

Dependencies remain acyclic: the core port imports only root identity evidence
types; the downstream PostgreSQL package imports both that port and the native
Kernel. No storage-specific transaction or Work type enters the core contract.
