package mfapostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
)

// readTrustedDeviceRevokeResult projects only a trusted original receipt after
// the service's authorized coordinator execution or recovery. Structural receipt
// validation is not authentication: caller-authored receipts must never reach
// this helper, and it grants no permission or current session/factor authority.
// The native receipt's record versions describe the independent revocation-set
// revision, not device row versions or factor authority. Committed counts come
// from its exact immutable command tombstones; no caller target is accepted.
func readTrustedDeviceRevokeResult(ctx context.Context, query trustedDeviceRevokeQuery, original identity.CommandResult) (mfa.TrustedDeviceRevokeResult, error) {
	if ctx == nil {
		return mfa.TrustedDeviceRevokeResult{}, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return mfa.TrustedDeviceRevokeResult{}, err
	}
	operation := identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.trusted-device-revoke", SchemaID: "mfa-trusted-device-revoke", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	effect := trustedDeviceRevokeEffect{Binding: original.Binding}
	if original.Validate() != nil || original.Feature == nil || original.Feature.Operation != operation || effect.validate() != nil {
		return mfa.TrustedDeviceRevokeResult{}, invalidAuthority()
	}

	// An unknown or noncommitted receipt must never disclose provisional device
	// changes, infer rollback from absent rows or require a database reader.
	if original.Outcome == identity.CommitOutcomeCommitted {
		if query == nil {
			return mfa.TrustedDeviceRevokeResult{}, identity.UnavailableError{}
		}
		var err error
		effect, err = recoverTrustedDeviceRevokeRows(ctx, query, original.Binding, "")
		if err != nil {
			if cause := identity.CallerCause(ctx); cause != nil {
				return mfa.TrustedDeviceRevokeResult{}, cause
			}
			return mfa.TrustedDeviceRevokeResult{}, identity.UnavailableError{}
		}
		if len(effect.Rows) == 0 || effect.AuthorityBefore != original.Feature.BeforeVersion || effect.AuthorityAfter != original.Feature.AfterVersion {
			return mfa.TrustedDeviceRevokeResult{}, identity.UnavailableError{}
		}
	}

	revocation, err := effect.result(original.Outcome)
	if err != nil {
		return mfa.TrustedDeviceRevokeResult{}, err
	}
	return mfa.TrustedDeviceRevokeResult{CommandID: original.Binding.CommandID, Outcome: original.Outcome, Revocation: revocation}, nil
}
