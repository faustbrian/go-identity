package postgres

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// SSODomainChallengeIssuanceSelection is non-authoritative metadata read by the
// native SSO owner from its selected generation slot. Neither this scalar value,
// a challenge digest nor a ciphertext hash is authenticated issuance evidence.
// PreparationGeneration is the original Kernel output generation, independently
// of Intent.Generation, which belongs to the SSO challenge lifecycle.
type SSODomainChallengeIssuanceSelection struct {
	TenantID              identity.TenantID
	IssuerID              identity.UserID
	CommandID             identity.CommandID
	Intent                SSODomainChallengeIntent
	Fingerprint           [32]byte
	PreparationGeneration uint64
	Digest                [32]byte
	IssuedAt, ExpiresAt   time.Time
}

func (SSODomainChallengeIssuanceSelection) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("postgres.SSODomainChallengeIssuanceSelection(redacted)"))
}

// SSODomainChallengeIssuanceContributor is the same exact registered native SSO
// preparation owner, not a caller callback or a descriptor-equivalent substitute.
// Authentication must decrypt/authenticate its original retained native output,
// compare the full original binding, selected intent/digest/window and original
// preparation generation, and return only pass/fail. It must not borrow the
// historical cookie, return plaintext, generate, mutate, use network/SQL, renew
// time or authorize the present requester. The bounded call occurs outside SQL;
// ciphertext is borrowed only for this invocation and must not be retained.
type SSODomainChallengeIssuanceContributor interface {
	FeatureAdmissionPreparationContributor
	FeatureCommitContributor
	AuthenticateSSODomainChallengeIssuance(context.Context, identity.CommandBinding, SSODomainChallengeIssuanceSelection, []byte) error
}

// SSODomainChallengeIssuance is authenticated historical provenance, not current
// permission or a verified domain. Only the exact native observation can produce
// its private state. Copies remain immutable; there is no scalar constructor,
// payload getter, credential, refreshed expiry or generic-receipt conversion.
type SSODomainChallengeIssuance struct{ state *ssoDomainChallengeIssuance }

type ssoDomainChallengeIssuance struct {
	binding  identity.CommandBinding
	selected SSODomainChallengeIssuanceSelection
}

func (SSODomainChallengeIssuance) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("postgres.SSODomainChallengeIssuance(redacted)"))
}
func (SSODomainChallengeIssuance) MarshalJSON() ([]byte, error) { return nil, invalidPreparation() }
func (SSODomainChallengeIssuance) MarshalText() ([]byte, error) { return nil, invalidPreparation() }

// Validate checks that this value came from the operation-owned observation,
// never whether it is still selected, unexpired or authorized for current work.
// Those facts must be fenced by the native Organization/SSO owners in Work.
func (r SSODomainChallengeIssuance) Validate() error {
	if r.state == nil {
		return invalidPreparation()
	}
	return nil
}

// Matches compares only authenticated immutable history with selected native
// metadata. A match grants no selection, current authorization or proof rights.
// A caller cannot turn its own scalars or a generic receipt into provenance.
func (r SSODomainChallengeIssuance) Matches(selected SSODomainChallengeIssuanceSelection) bool {
	return r.state != nil && r.state.selected == selected
}

func validSSODomainChallengeIssuanceSelection(s SSODomainChallengeIssuanceSelection) bool {
	if _, err := SSODomainChallengeFields(s.Intent); err != nil {
		return false
	}
	if _, err := identity.ParseCommandID(string(s.CommandID)); err != nil {
		return false
	}
	return queryScopeText(string(s.TenantID)) && queryScopeText(string(s.IssuerID)) && s.Fingerprint != ([32]byte{}) &&
		s.PreparationGeneration != 0 && s.Digest != ([32]byte{}) && postgresExactTime(s.IssuedAt) && postgresExactTime(s.ExpiresAt) &&
		s.ExpiresAt.After(s.IssuedAt) && s.ExpiresAt.Sub(s.IssuedAt) <= 24*time.Hour
}

// ObserveSSODomainChallengeIssuance authenticates only an original committed
// challenge issuance through its already registered native preparation owner.
// It has no generic actor/query-policy fallback and conveys no present requester
// authority. Native composition must establish its current requester separately;
// later Organization Work must recheck the selected slot, expiry and authority.
// The primary receipt, exact plan/registration/fingerprint and retained-key/output
// generation are checked before the native owner authenticates retained ciphertext.
// No ciphertext or capability is returned, and no secret is regenerated or revealed.
func (c *Coordinator) ObserveSSODomainChallengeIssuance(ctx context.Context, selected SSODomainChallengeIssuanceSelection, owner SSODomainChallengeIssuanceContributor) (SSODomainChallengeIssuance, error) {
	out, err := c.observeSSODomainChallengeIssuance(ctx, selected, owner, nil)
	return out.issuance, err
}

type domainIssuancePreparation struct {
	issuance SSODomainChallengeIssuance
	plan     CapabilityPlan
}

func (c *Coordinator) observeSSODomainChallengeIssuance(ctx context.Context, selected SSODomainChallengeIssuanceSelection, owner SSODomainChallengeIssuanceContributor, consuming *identity.CommandBinding) (out domainIssuancePreparation, err error) {
	defer func() {
		if recover() != nil {
			out, err = domainIssuancePreparation{}, identity.UnavailableError{}
		}
	}()
	if ctx == nil || c == nil || c.registry == nil || c.commandRead == nil || c.maximumDuration <= 0 || c.maximumDuration > time.Minute || !validSSODomainChallengeIssuanceSelection(selected) {
		return out, invalidPreparation()
	}
	feature := FeatureRegistration{Operation: SSODomainChallengeOperation(), Contributor: SSODomainChallengeDescriptor()}
	entry, err := c.registry.selectFeatureOperation(feature)
	if err != nil || !sameParticipant(entry.contributor, owner) {
		return out, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	observed, readErr := c.commandRead(ctx, selected.CommandID)
	if ctx.Err() != nil {
		return out, readFailure(ctx, ctx.Err())
	}
	query := identity.RecoveryQuery{CommandID: selected.CommandID, TenantID: selected.TenantID,
		UserID: selected.IssuerID, ActorID: identity.ActorID(selected.IssuerID), ActorKind: authorization.SubjectUser,
		OperationID: ssoDomainChallengeID, RecordID: selected.Intent.ClaimID}
	binding, operation, err := commandObservationScope(query, observed, readErr)
	if err != nil {
		return out, err
	}
	if operation == nil || *operation != feature.Operation || observed.state == nil || *observed.state != "committed" ||
		!postgresExactTime(observed.now) || observed.now.Before(selected.IssuedAt) || !observed.now.Before(selected.ExpiresAt) {
		return out, identity.ForbiddenError{}
	}
	if len(observed.fingerprint) != 32 || !bytes.Equal(observed.fingerprint, selected.Fingerprint[:]) {
		return out, identity.ForbiddenError{}
	}
	result, resultErr := commandReceipt(query, observed, nil)
	plan, planErr := decodeFeaturePlan(binding, selected.Fingerprint, observed.plan)
	lifecycle := SSODomainChallengeLifecycle(selected.Intent.Generation)
	if resultErr != nil || result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil ||
		result.Feature.Operation != feature.Operation || result.Feature.BeforeVersion != lifecycle.BeforeVersion || result.Feature.AfterVersion != lifecycle.AfterVersion ||
		planErr != nil || plan.Feature == nil || *plan.Feature != feature || plan.SubjectType != "sso_domain_challenge" || plan.Lifecycle == nil || *plan.Lifecycle != lifecycle {
		return out, identity.UnavailableError{}
	}
	if c.pool == nil || c.pool.Raw() == nil {
		return out, identity.UnavailableError{}
	}
	retained, generation, err := c.readFeaturePreparation(ctx, query, binding, feature, owner, observed)
	defer clear(retained)
	if err != nil {
		return out, err
	}
	if generation != selected.PreparationGeneration {
		return out, identity.ForbiddenError{}
	}
	if err := authenticateSSODomainChallengeIssuance(ctx, owner, binding, selected, retained); err != nil {
		return out, err
	}
	if consuming != nil {
		native, ok := owner.(SSODomainChallengeConsumptionPreparer)
		if !ok {
			return out, identity.ForbiddenError{}
		}
		prepared, prepareErr := native.PrepareSSODomainChallengeConsumption(ctx, binding, *consuming, selected, retained)
		if ctx.Err() != nil {
			return out, readFailure(ctx, ctx.Err())
		}
		if prepareErr != nil || !validSSODomainConsumptionPreparedPlan(*consuming, selected, plan, prepared) {
			return out, identity.ForbiddenError{}
		}
		out.plan = prepared
	}
	if ctx.Err() != nil {
		return out, readFailure(ctx, ctx.Err())
	}
	out.issuance = SSODomainChallengeIssuance{state: &ssoDomainChallengeIssuance{binding: binding, selected: selected}}
	return out, nil
}

func authenticateSSODomainChallengeIssuance(ctx context.Context, owner SSODomainChallengeIssuanceContributor, binding identity.CommandBinding, selected SSODomainChallengeIssuanceSelection, wire []byte) (err error) {
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
	}()
	if ctx == nil || nilQueryDependency(owner) || len(wire) == 0 || len(wire) > 96<<10 {
		return identity.ForbiddenError{}
	}
	if ctx.Err() != nil {
		return readFailure(ctx, ctx.Err())
	}
	authenticationErr := owner.AuthenticateSSODomainChallengeIssuance(ctx, binding, selected, wire)
	if ctx.Err() != nil {
		return readFailure(ctx, ctx.Err())
	}
	if authenticationErr != nil {
		return identity.ForbiddenError{}
	}
	return nil
}
