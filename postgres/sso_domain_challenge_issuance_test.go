package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// This owner deliberately authenticates nothing. These tests prove denial and
// registry identity only; no successful native issuance receipt is fabricated.
type domainChallengeIssuanceDenyOwner struct{ domainChallengeOwner }

func (*domainChallengeIssuanceDenyOwner) AdmitFeaturePreparation(context.Context, Work, identity.Command) error {
	return identity.ForbiddenError{}
}
func (*domainChallengeIssuanceDenyOwner) ValidateFeaturePreparation(identity.Command, CommandPlan) error {
	return identity.ForbiddenError{}
}
func (*domainChallengeIssuanceDenyOwner) GenerateFeaturePreparation(context.Context, identity.Command, uint64) ([]byte, error) {
	return nil, identity.ForbiddenError{}
}
func (*domainChallengeIssuanceDenyOwner) RestoreFeaturePreparation(context.Context, identity.Command, uint64, []byte) (identity.Command, CommandPlan, error) {
	return identity.Command{}, CommandPlan{}, identity.ForbiddenError{}
}
func (*domainChallengeIssuanceDenyOwner) PrepareFeatureAdmission(context.Context, identity.Command) (FeaturePreparationAdmission, error) {
	return nil, identity.ForbiddenError{}
}
func (*domainChallengeIssuanceDenyOwner) RestoreFeatureAdmission(context.Context, identity.Command, uint64, []byte) (FeaturePreparationAdmission, error) {
	return nil, identity.ForbiddenError{}
}
func (*domainChallengeIssuanceDenyOwner) CheckFeatureCommit(context.Context, Work, identity.Command) error {
	return identity.ForbiddenError{}
}
func (*domainChallengeIssuanceDenyOwner) AuthenticateSSODomainChallengeIssuance(context.Context, identity.CommandBinding, SSODomainChallengeIssuanceSelection, []byte) error {
	return identity.ForbiddenError{}
}

func TestSSODomainChallengeIssuanceRejectsWrongInstanceAndMissingOriginal(t *testing.T) {
	for _, name := range []string{"missing original", "same descriptor wrong instance", "retired original", "foreign tenant", "pending original", "aborted original", "expired original", "not yet issued"} {
		t.Run(name, func(t *testing.T) {
			spec, intent := domainChallengeCommandFixture(t)
			now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
			selected := SSODomainChallengeIssuanceSelection{TenantID: spec.Binding.TenantID, IssuerID: spec.Binding.UserID, CommandID: spec.Binding.CommandID, Intent: intent, Fingerprint: [32]byte{1}, PreparationGeneration: 1, Digest: [32]byte{2}, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
			owner := &domainChallengeIssuanceDenyOwner{domainChallengeOwner{scopeFeatureParticipant{operations: []identity.FeatureOperation{spec.Operation}}}}
			registry, err := NewContributorRegistry([]Contributor{owner})
			if err != nil {
				t.Fatal(err)
			}
			claim, err := prepareClaim(featureCodecCommand(t, spec), [32]byte{1})
			if err != nil {
				t.Fatal(err)
			}
			state := "committed"
			observed := commandObservation{tenant: string(selected.TenantID), purpose: ssoDomainChallengeID, scope: claim.safeFields, state: &state, now: now}
			readErr := error(nil)
			candidate := SSODomainChallengeIssuanceContributor(owner)
			switch name {
			case "missing original":
				readErr = pgx.ErrNoRows
			case "same descriptor wrong instance":
				candidate = &domainChallengeIssuanceDenyOwner{owner.domainChallengeOwner}
			case "retired original":
				observed.retired = true
			case "foreign tenant":
				observed.tenant = "another-tenant"
			case "pending original":
				state = "pending"
			case "aborted original":
				state = "aborted"
			case "expired original":
				selected.ExpiresAt = now
			case "not yet issued":
				selected.IssuedAt = now.Add(time.Second)
			}
			c := &Coordinator{registry: registry, maximumDuration: time.Second, commandRead: func(context.Context, identity.CommandID) (commandObservation, error) { return observed, readErr }}
			receipt, err := c.ObserveSSODomainChallengeIssuance(t.Context(), selected, candidate)
			if err == nil || receipt.Validate() == nil {
				t.Fatal("unauthenticated original produced usable issuance provenance")
			}
		})
	}
}

func TestSSODomainChallengeIssuanceDoesNotAuthenticateAlteredPreparation(t *testing.T) {
	owner := &domainChallengeIssuanceDenyOwner{}
	var receipt SSODomainChallengeIssuance
	if receipt.Validate() == nil {
		t.Fatal("zero provenance usable")
	}
	for _, wire := range [][]byte{nil, {}, []byte("altered-encrypted-output")} {
		err := authenticateSSODomainChallengeIssuance(t.Context(), owner, identity.CommandBinding{}, SSODomainChallengeIssuanceSelection{}, wire)
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) {
			t.Fatal("native refusal not conserved", err)
		}
	}
}

func TestSSODomainChallengeIssuanceAuthenticationConservesCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := authenticateSSODomainChallengeIssuance(ctx, &domainChallengeIssuanceDenyOwner{}, identity.CommandBinding{}, SSODomainChallengeIssuanceSelection{}, []byte("retained-output"))
	var cancelled identity.CancelledError
	if !errors.As(err, &cancelled) {
		t.Fatal("cancelled observation lost its cancellation classification", err)
	}
}
