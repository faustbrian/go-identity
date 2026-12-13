package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// TrustedDeviceOutputCleanupConfiguration selects native trusted-device payload
// disposal under an existing pending account anonymization. It neither enables
// remembered-device sign-in nor selects the independent mixed MFA worker.
type TrustedDeviceOutputCleanupConfiguration struct {
	// Enable exposes the trusted Go worker after graph initialization. False
	// retains and validates the selected forward history without dispatch.
	Enable bool
	// UseInstalledHistory validates already-installed native disposal history
	// instead of planning its expansion, validation and concurrent index stages.
	// Keep the installed forward schema when disabling the worker or reverting
	// runtime code: disposed credential payloads cannot be reconstructed.
	UseInstalledHistory bool
}

// ComposeStoresWithTrustedDeviceOutputCleanup adds an opt-in bounded Go cleanup
// workflow to the native privacy and password/TOTP device-issuance owners. It
// selects no HTTP route, scheduler, MFA acknowledgement or optional revocation
// authority. Construction performs no IO; apply/check the selected migration
// history and initialize the graph before obtaining a worker.
func ComposeStoresWithTrustedDeviceOutputCleanup(c StoreConfiguration, d ReferenceDependencies, selected TrustedDeviceOutputCleanupConfiguration) (StoreSet, error) {
	if c.UserAnonymization == nil || c.PasswordSignin == nil || c.PasswordSignin.TrustedDevice == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_user_anonymization_trusted_device_outputs"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{trustedDeviceOutputCleanup: &selected})
}

// UserAnonymizationTrustedDeviceOutputWorker borrows an initialized Reference
// graph for one explicitly selected native payload partition. It starts no jobs
// and grants no authentication or account-completion authority.
type UserAnonymizationTrustedDeviceOutputWorker struct{ service UserAnonymizationService }

// UserAnonymizationTrustedDeviceOutputs returns the selected trusted Go worker.
// Default, retained-only, uncomposed and closed graphs expose no worker. Calls
// through a retained handle still require the graph's runtime initialization.
func (f FeatureSet) UserAnonymizationTrustedDeviceOutputs() (*UserAnonymizationTrustedDeviceOutputWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	graph := f.state.features
	if f.state.closed || graph == nil || !graph.composed || graph.userAnonymization == nil ||
		graph.userAnonymization.trustedDeviceOutputCleanup == nil || !graph.userAnonymization.trustedDeviceOutputCleanup.Enable {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationTrustedDeviceOutputWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Sweep commits one bounded native trusted-device payload page for the exact
// admitted subject. Active devices become generically revoked; retained issuing
// lineage and existing revoke attribution remain exact. Held pages have no
// progress. Start with an empty cursor and retain NextAfter only on success;
// after uncertain commit, retry from the last confirmed cursor. Even a drained
// page does not acknowledge the whole MFA consumer or complete the account.
func (w *UserAnonymizationTrustedDeviceOutputWorker) Sweep(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, page mfapg.UserAnonymizeTrustedDevicePage) (mfapg.UserAnonymizeTrustedDevicePageResult, error) {
	if w == nil {
		return mfapg.UserAnonymizeTrustedDevicePageResult{}, identity.UnavailableError{}
	}
	return runSelectedUserAnonymizationCleanup(ctx, w.service, scope,
		func(s *userAnonymizationState) bool {
			return s.trustedDeviceOutputCleanup != nil && s.trustedDeviceOutputCleanup.Enable
		},
		func(ctx context.Context, tx pgx.Tx, s *userAnonymizationState) (mfapg.UserAnonymizeTrustedDevicePageResult, error) {
			return mfapg.EraseUserAnonymizeTrustedDevicePage(ctx, tx, scope, s.trustedDeviceOutputSelection, page)
		})
}
