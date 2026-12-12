package mfapostgres

import (
	"math"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

// These values describe an exact native storage transition, not authority to
// perform it. The protected native participant must supply the actual rows and
// independent subject-set revision from its owning transaction or tombstones.
type trustedDeviceRevokeEffect struct {
	Binding         identity.CommandBinding
	DeviceID        mfa.TrustedDeviceID
	AuthorityBefore uint64
	AuthorityAfter  uint64
	Rows            []trustedDeviceRevokeRow
}

type trustedDeviceRevokeRow struct {
	TenantID      identity.TenantID
	UserID        identity.UserID
	DeviceID      mfa.TrustedDeviceID
	BeforeVersion uint64
	AfterVersion  uint64
}

func (e trustedDeviceRevokeEffect) validate() error {
	operation := identity.FeatureOperation{
		Owner: "identity/mfa", OperationID: "identity.mfa.trusted-device-revoke",
		SchemaID: "mfa-trusted-device-revoke", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
	}
	binding := e.Binding
	if binding.ValidateFor(operation) != nil || binding.ActorKind != authorization.SubjectUser ||
		string(binding.ActorID) != string(binding.UserID) || binding.RecordID != string(binding.UserID) {
		return invalidAuthority()
	}
	if e.DeviceID != "" {
		if _, err := identity.ParseCommandID(string(e.DeviceID)); err != nil {
			return invalidAuthority()
		}
	}
	// TrustedDeviceRevocationResult permits a completed count of only 1..100.
	// Reject an oversized all-device set, rather than reporting a partial revoke.
	if len(e.Rows) > 100 || e.DeviceID != "" && len(e.Rows) > 1 {
		return invalidAuthority()
	}
	if len(e.Rows) == 0 {
		if e.AuthorityAfter != e.AuthorityBefore {
			return invalidAuthority()
		}
		return nil
	}
	// Absence before the first actual mutation is represented by zero; only its
	// resulting positive revision can be persisted or disclosed as an observation.
	if e.AuthorityBefore == math.MaxUint64 || e.AuthorityAfter != e.AuthorityBefore+1 {
		return invalidAuthority()
	}
	seen := make(map[mfa.TrustedDeviceID]struct{}, len(e.Rows))
	for _, row := range e.Rows {
		if row.TenantID != binding.TenantID || row.UserID != binding.UserID ||
			row.BeforeVersion == 0 || row.BeforeVersion == math.MaxUint64 || row.AfterVersion != row.BeforeVersion+1 ||
			e.DeviceID != "" && row.DeviceID != e.DeviceID {
			return invalidAuthority()
		}
		if _, err := identity.ParseCommandID(string(row.DeviceID)); err != nil {
			return invalidAuthority()
		}
		if _, duplicate := seen[row.DeviceID]; duplicate {
			return invalidAuthority()
		}
		seen[row.DeviceID] = struct{}{}
	}
	return nil
}

// result projects only an authoritative coordinator outcome. A provisional
// transition never establishes commit, and durable invalidation alone does not
// prove that caches or live credential-use paths have completed propagation.
func (e trustedDeviceRevokeEffect) result(outcome identity.CommitOutcome) (mfa.TrustedDeviceRevocationResult, error) {
	if err := e.validate(); err != nil {
		return mfa.TrustedDeviceRevocationResult{}, err
	}
	observation := session.RevocationResultSpec{CommandID: e.Binding.CommandID, Outcome: outcome}
	count := uint32(0)
	switch outcome {
	case identity.CommitOutcomeCommitted:
		if len(e.Rows) == 0 {
			return mfa.TrustedDeviceRevocationResult{}, invalidAuthority()
		}
		count = uint32(len(e.Rows))
		observation.Status = identity.RevocationPending
		observation.AuthorityVersion = e.AuthorityAfter
	case identity.CommitOutcomeUnknown:
		observation.Status = identity.RevocationUnknown
	case identity.CommitOutcomeNotCommitted, identity.CommitOutcomeConflict, identity.CommitOutcomeInProgress:
	default:
		return mfa.TrustedDeviceRevocationResult{}, invalidAuthority()
	}
	propagation, err := session.NewRevocationResult(observation)
	if err != nil {
		return mfa.TrustedDeviceRevocationResult{}, err
	}
	return mfa.TrustedDeviceRevocationResult{Outcome: outcome, RevokedCount: count, Propagation: propagation}, nil
}
