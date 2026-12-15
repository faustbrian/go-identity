package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

type privacyPolicyEmptyContributor struct{ owner string }

var _ PrivacyExportStagedContributor = privacyPolicyEmptyContributor{}

// NewPrivacyExportPolicyEmptyContributor selects a fixed V1 portable projection
// with no permitted row fields. It proves that projection is empty, not that
// the owner's underlying records are absent. It cannot replace an unavailable
// contributor that owns portable rows.
//
// The original coordinator must track the subject lifecycle. The contributor
// captures and rechecks its actual positive frontier, without reading any
// underlying owner data or opening a separate transaction.
func NewPrivacyExportPolicyEmptyContributor(owner string) (privacyPolicyEmptyContributor, error) {
	// These fixed V1 manifest owners have no entry in the portable row schema.
	// Locale preferences have a dedicated row path and are not policy-empty.
	switch owner {
	case "audit", "authorization", "identity/apikey", "identity/delivery", "identity/otp", "identity/password", "identity/risk", "scim":
		return privacyPolicyEmptyContributor{owner: owner}, nil
	default:
		return privacyPolicyEmptyContributor{}, identity.InvalidInputError{Field: "privacy_export_policy_empty_owner"}
	}
}

func (p privacyPolicyEmptyContributor) Descriptor() ContributorDescriptor {
	if p.owner == "" {
		return ContributorDescriptor{}
	}
	return ContributorDescriptor{Owner: p.owner, ContractID: p.owner + "/privacy-cut-v1", Version: 1}
}

func (p privacyPolicyEmptyContributor) CapturePrivacyExportCut(ctx context.Context, w PrivacyExportCutWork) (uint64, error) {
	if p.owner == "" {
		return 0, invalidPlan()
	}
	return w.ReadTrackedLifecyclePosition(ctx, p)
}

func (p privacyPolicyEmptyContributor) CapturePrivacyExportFragment(ctx context.Context, w PrivacyExportFragmentWork) (PrivacyExportFragmentCapture, error) {
	if p.owner == "" {
		return PrivacyExportFragmentCapture{}, invalidPlan()
	}
	position, err := w.ReadTrackedLifecyclePosition(ctx, p)
	if err != nil {
		return PrivacyExportFragmentCapture{}, err
	}
	return PrivacyExportFragmentCapture{Position: position, Classification: identity.PrivacyExportFragmentNotApplicable}, nil
}
