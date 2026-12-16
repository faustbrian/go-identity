package postgres

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// These private helpers are deliberately unselected. FeatureScope authenticates
// callback custody, not independent approval. They must not acquire a public
// constructor, registration or caller until the coordinator and MFA owner prove
// the approved exact intent and complete affected-session set in the same Work.
// identity-mfa.md requires affected sessions, not every session in the tenant or
// an inferred all-subject set. Session selection therefore belongs upstream.
type adminMFAResetSessionRow struct {
	ID      string
	Version uint64
}

type adminMFAResetSessionPlan struct {
	intent      mfa.AdminMFAResetIntent
	binding     identity.CommandBinding
	fingerprint [32]byte
	generation  uint64
	lifecycle   kernel.LifecyclePlan
	rows        []adminMFAResetSessionRow
}

func adminMFAResetSessionOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.admin.mfa-reset", SchemaID: "mfa-admin-reset", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// newAdminMFAResetSessionPlan freezes correlation, not authority. The schema is
// private pending coordinator adoption; the MFA owner must bind every intent
// field to its immutable command and approval before supplying the affected set.
// The 1024-row limit matches the native MFA disposition's bounded local work;
// overflow rejects the complete operation, never silently truncates its set.
func newAdminMFAResetSessionPlan(intent mfa.AdminMFAResetIntent, binding identity.CommandBinding, fingerprint [32]byte, generation uint64, lifecycle kernel.LifecyclePlan, rows []adminMFAResetSessionRow) (adminMFAResetSessionPlan, error) {
	p := adminMFAResetSessionPlan{intent: intent, binding: binding, fingerprint: fingerprint, generation: generation, lifecycle: lifecycle, rows: slices.Clone(rows)}
	if err := p.validate(); err != nil {
		return adminMFAResetSessionPlan{}, err
	}
	return p, nil
}

func (p adminMFAResetSessionPlan) validate() error {
	if p.intent.Validate() != nil || p.fingerprint == ([32]byte{}) || p.generation == 0 || len(p.rows) > 1024 {
		return session.ErrInvalidSessionCommand
	}
	i, b, l, op := p.intent.Spec(), p.binding, p.lifecycle, adminMFAResetSessionOperation()
	_, commandErr := identity.ParseCommandID(string(b.CommandID))
	if commandErr != nil || b.TenantID != i.TenantID || b.UserID != i.UserID || b.ActorID != i.AdministratorID || b.AnonymousFlowID != "" || b.RecordID != string(i.UserID) || b.OperationID != op.OperationID || b.SchemaID != op.SchemaID || b.SchemaVersion != op.SchemaVersion {
		return session.ErrInvalidSessionCommand
	}
	if l.EventType != "factor.reset.v1" || l.BeforeVersion != i.ExpectedAuthorityVersion || l.AfterVersion != i.ExpectedAuthorityVersion+1 {
		return session.ErrInvalidSessionCommand
	}
	previous := ""
	for _, row := range p.rows {
		if !scopeID(row.ID) || row.ID <= previous || row.Version == 0 {
			return session.ErrInvalidSessionCommand
		}
		previous = row.ID
	}
	return nil
}

// digest identifies only the exact proposed local disposition. It is not a
// committed result, persisted receipt, approval or recovery-success assertion.
func (p adminMFAResetSessionPlan) digest() ([32]byte, error) {
	if err := p.validate(); err != nil {
		return [32]byte{}, err
	}
	intentDigest, err := p.intent.Digest()
	if err != nil {
		return [32]byte{}, err
	}
	wire, err := json.Marshal(struct {
		Domain       string
		IntentDigest [32]byte
		Binding      identity.CommandBinding
		Fingerprint  [32]byte
		Generation   uint64
		Lifecycle    kernel.LifecyclePlan
		Rows         []adminMFAResetSessionRow
	}{"identity-admin-mfa-reset-session-plan-v1", intentDigest, p.binding, p.fingerprint, p.generation, p.lifecycle, p.rows})
	if err != nil {
		return [32]byte{}, err
	}
	defer clear(wire)
	return sha256.Sum256(wire), nil
}

func (adminMFAResetSessionPlan) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.adminMFAResetSessionPlan(redacted)"))
}

func (adminMFAResetSessionPlan) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (adminMFAResetSessionPlan) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
