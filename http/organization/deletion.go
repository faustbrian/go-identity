package organizationhttp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// DeletionPlan is identity.organization.deletion-plan, the reviewed catalog
// addition that retains the cascade plan identity.organization.delete cites.
const DeletionPlan = organization.RetainDeletionPlan

// DeletionPlanOperationRequest retains one deletion plan. Key is derived by
// the transport from the tenant, organization and request key; Proof is the
// original identity.organization.delete action proof, which retention does not
// consume.
type DeletionPlanOperationRequest struct {
	Authentication      organization.Authentication
	IdempotencyKey      identity.IdempotencyKey
	Key                 organization.DeletionPlanKey
	OrganizationVersion uint64
	Proof               auth.ReauthenticationProof
	CorrelationID       string
}

// DeletionPlanner retains the generation-bound deletion plan of an archived
// organization at its exact version under the current owner and delete policy.
// A matching keyed retry returns the retained plan. Calls honor ctx and
// support concurrent independent requests. A plan admits no deletion.
type DeletionPlanner interface {
	RetainDeletionPlan(context.Context, DeletionPlanOperationRequest) (organization.DeletionPlan, error)
}

// DeletionOperationRequest admits deletion of an archived organization against
// the plan it cites by organization, version and digest. Proof is a fresh
// identity.organization.delete action proof that admission consumes.
type DeletionOperationRequest struct {
	Authentication      organization.Authentication
	IdempotencyKey      identity.IdempotencyKey
	OrganizationID      organization.ID
	OrganizationVersion uint64
	PlanDigest          organization.DeletionPlanDigest
	Reason              string
	Proof               auth.ReauthenticationProof
	CorrelationID       string
}

// Deleter atomically admits authority-denying deletion as deletion-pending.
// The cascade is set only for a committed admission. A placed hold is
// organization.ErrForbidden and an uninitialized hold is
// organization.ErrHoldUninitialized; a stale or unknown plan is
// organization.ErrConflict. A matching keyed retry returns the original
// outcome. Calls honor ctx and support concurrent independent requests.
type Deleter interface {
	Delete(context.Context, DeletionOperationRequest, string) (organization.StoreResult, *organization.LifecycleCascadeResult, error)
}

func deletionOperation(op organization.Operation) bool {
	return op == DeletionPlan || op == organization.Delete
}

// deletionPlanKey derives the plan's cascade ID from the tenant, organization
// and request key under the deployment's secret cascade key, so a keyed retry
// cites the same plan and a returned or journaled cascade ID cannot be used to
// recover the request key. Generation is 1: a new plan uses a new request key.
func deletionPlanKey(secret [32]byte, tenant identity.TenantID, org organization.ID, key identity.IdempotencyKey) (organization.DeletionPlanKey, error) {
	if secret == ([32]byte{}) {
		return organization.DeletionPlanKey{}, organization.ErrUnavailable
	}
	mac := hmac.New(sha256.New, secret[:])
	_, _ = mac.Write([]byte("golib.identity.organization.deletion-plan.cascade.v1\x00" + string(tenant) + "\x00" + string(org)))
	var authority [32]byte
	copy(authority[:], mac.Sum(nil))
	digest, err := key.Digest(authority)
	if err != nil {
		return organization.DeletionPlanKey{}, organization.ErrInvalidInput
	}
	id, err := organization.ParseCascadeID(base64.RawURLEncoding.EncodeToString(digest[:16]))
	if err != nil {
		return organization.DeletionPlanKey{}, organization.ErrInvalidInput
	}
	k := organization.DeletionPlanKey{TenantID: tenant, OrganizationID: org, CascadeID: id, Generation: 1}
	return k, k.Validate()
}

// deletionProof resolves the original delete-action proof selected by ProofID.
func deletionProof(ctx context.Context, c Config, in *requestInput) (auth.ReauthenticationProof, error) {
	r, err := c.LifecycleProofs.Reauthentication(ctx, in.transferProofID)
	if ctx.Err() != nil || in.observed.ValidateAt(c.Now()) != nil {
		return auth.ReauthenticationProof{}, organization.ErrUnavailable
	}
	if errors.Is(err, auth.ErrInvalidProof) {
		return auth.ReauthenticationProof{}, organization.ErrForbidden
	}
	if err != nil {
		return auth.ReauthenticationProof{}, organization.ErrUnavailable
	}
	p := r.Proof
	if p.Proof.ID != in.transferProofID || p.Proof.Tenant != string(in.auth.TenantID) || p.Proof.Subject != string(in.actor) || p.Action != string(organization.Delete) || p.Proof.Audience != c.LifecycleAudience {
		return auth.ReauthenticationProof{}, organization.ErrForbidden
	}
	return p, nil
}

func dispatchDeletion(ctx context.Context, c Config, in *requestInput) (organization.StoreResult, *organization.LifecycleCascadeResult, error) {
	p, err := deletionProof(ctx, c, in)
	if err != nil {
		return organization.StoreResult{}, nil, err
	}
	return c.Deleter.Delete(ctx, DeletionOperationRequest{Authentication: in.auth, IdempotencyKey: in.key, OrganizationID: in.org, OrganizationVersion: in.orgVersion, PlanDigest: in.planDigest, Reason: in.lifecycleReason, Proof: p, CorrelationID: in.correlation}, in.facts.ClientIP().String())
}

// DeletionPlanResponse projects retained plan metadata only. It is not an
// admission, a legal-hold read or a closure claim.
type DeletionPlanResponse struct {
	OrganizationID      organization.ID        `json:"organizationID"`
	OrganizationVersion uint64                 `json:"organizationVersion"`
	CascadeID           organization.CascadeID `json:"cascadeID"`
	Generation          uint64                 `json:"generation"`
	PlanDigest          string                 `json:"planDigest"`
	ArchivedAt          time.Time              `json:"archivedAt"`
	RestoreEligibleAt   time.Time              `json:"restoreEligibleAt"`
}

// CascadeView is the generation-bound cascade a committed deletion admitted.
type CascadeView struct {
	CascadeID  organization.CascadeID `json:"cascadeID"`
	Generation uint64                 `json:"generation"`
	Status     string                 `json:"status"`
}

func retainDeletionPlan(ctx context.Context, c Config, in *requestInput) (DeletionPlanResponse, error) {
	key, err := deletionPlanKey(c.DeletionCascadeKey, in.auth.TenantID, in.org, in.key)
	if err != nil {
		return DeletionPlanResponse{}, err
	}
	p, err := deletionProof(ctx, c, in)
	if err != nil {
		return DeletionPlanResponse{}, err
	}
	plan, err := c.DeletionPlanner.RetainDeletionPlan(ctx, DeletionPlanOperationRequest{Authentication: in.auth, IdempotencyKey: in.key, Key: key, OrganizationVersion: in.orgVersion, Proof: p, CorrelationID: in.correlation})
	if err != nil {
		return DeletionPlanResponse{}, err
	}
	spec, err := plan.Spec()
	if err != nil || spec.Key != key || spec.OrganizationVersion != in.orgVersion || spec.ArchivedAt.IsZero() {
		return DeletionPlanResponse{}, organization.ErrUnavailable
	}
	digest := plan.Digest()
	return DeletionPlanResponse{OrganizationID: in.org, OrganizationVersion: spec.OrganizationVersion, CascadeID: key.CascadeID, Generation: key.Generation, PlanDigest: base64.RawURLEncoding.EncodeToString(digest[:]), ArchivedAt: spec.ArchivedAt.UTC(), RestoreEligibleAt: spec.ArchivedAt.Add(organization.DeletionRestoreWindow).UTC()}, nil
}

// deletionCascadeView validates the cascade of a committed admission. Any
// other outcome carries none.
func deletionCascadeView(committed bool, cascade *organization.LifecycleCascadeResult) (*CascadeView, bool) {
	if !committed {
		return nil, cascade == nil
	}
	if cascade == nil || cascade.Validate() != nil || cascade.Status != organization.CascadeDeletionPending || len(cascade.ExternalLimitations) != 0 {
		return nil, false
	}
	return &CascadeView{CascadeID: cascade.CascadeID, Generation: cascade.Generation, Status: "deletion-pending"}, true
}

func decodePlanDigest(raw string) (organization.DeletionPlanDigest, bool) {
	var out organization.DeletionPlanDigest
	if len(raw) != 43 {
		return out, false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil || len(b) != len(out) || base64.RawURLEncoding.EncodeToString(b) != raw {
		return out, false
	}
	copy(out[:], b)
	return out, out != organization.DeletionPlanDigest{}
}
