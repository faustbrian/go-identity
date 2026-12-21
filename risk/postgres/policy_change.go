package postgres

import (
	"bytes"
	"slices"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/jackc/pgx/v5"
)

// RiskPolicyChangeConfig selects one provisioned tenant policy and one actual
// Authentication-limit tightening successor. PolicyID/PolicyVersion identify
// existing service authorization, distinct from the core policy versions.
// Generation is the expected native policy generation. EvidenceKeys are the
// unchanged copied startup custody; their bytes never enter a transition or row.
// DigestKeyReference/Generation name the existing evidence-linkage key, not a
// key-management operation. Install schema and explicit genesis before selection.
type RiskPolicyChangeConfig struct {
	Schema, PolicyID, AuthorityNamespace string
	TenantID                             identity.TenantID
	RiskPolicyID                         identity.SubjectID
	PolicyVersion, Generation            uint64
	MaximumDuration                      time.Duration
	Current, Next                        risk.Policy
	DigestKeyReference                   string
	DigestKeyGeneration                  uint32
	EvidenceKeys                         []risk.EvidenceKey
}

// RiskPolicyChangeAuthority owns the primary current selection and exact native
// transition through original Coordinator Work. It retains actual immutable
// policies, not a version-label mirror. It has no pool, transaction, provider,
// credential issuer or separate command journal. Composition is immutable.
type RiskPolicyChangeAuthority struct {
	config RiskPolicyChangeConfig
	schema string
}

// NewRiskPolicyChangeAuthority validates/copies trusted composition without IO.
// This finite profile permits only a positive strictly lower Authentication
// limit and immediate core version successor, preserving every other setting.
func NewRiskPolicyChangeAuthority(c RiskPolicyChangeConfig) (*RiskPolicyChangeAuthority, error) {
	current, next := c.Current.Binding(), c.Next.Binding()
	admission, err := c.Next.Admit("identity.password.signin")
	if err != nil || !current.Valid() || !next.Valid() {
		return nil, risk.ErrInvalidPolicy
	}
	expected, err := c.Current.TightenAuthenticationLimit(admission.Profile.Limit)
	if err != nil || expected.Binding() != next || !validSchema(c.Schema) || !executorID(c.PolicyID) || len(c.PolicyID) > 128 ||
		!executorID(c.AuthorityNamespace) || len(c.AuthorityNamespace) > 128 || !executorID(c.DigestKeyReference) || len(c.DigestKeyReference) > 64 ||
		c.PolicyVersion == 0 || c.Generation == 0 || c.Generation == ^uint64(0) || c.DigestKeyGeneration == 0 ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second || len(c.EvidenceKeys) < 1 || len(c.EvidenceKeys) > 16 {
		return nil, risk.ErrInvalidPolicy
	}
	for _, id := range []string{string(c.TenantID), string(c.RiskPolicyID)} {
		if _, err := identity.ParseSubjectID(id); err != nil {
			return nil, risk.ErrInvalidPolicy
		}
	}
	for i, key := range c.EvidenceKeys {
		if key == (risk.EvidenceKey{}) || slices.Contains(c.EvidenceKeys[:i], key) {
			return nil, risk.ErrInvalidPolicy
		}
	}
	c.EvidenceKeys = slices.Clone(c.EvidenceKeys)
	return &RiskPolicyChangeAuthority{config: c, schema: pgx.Identifier{c.Schema}.Sanitize()}, nil
}

// RiskPolicySelection is immutable trusted configuration of one concrete core
// policy at its native generation. It is not a current-state observation or
// permission: every selected native phase must recheck the primary row.
type RiskPolicySelection struct {
	owner      *RiskPolicyChangeAuthority
	policy     risk.Policy
	generation uint64
}

// Valid reports configured selection, not currentness or native authority.
func (s RiskPolicySelection) Valid() bool {
	return s.owner != nil && s.policy.Binding().Valid() && s.generation > 0
}

// Binding identifies the actual configured immutable definition, or zero.
func (s RiskPolicySelection) Binding() risk.PolicyBinding { return s.policy.Binding() }

// SelectPolicy maps only the trusted constructor's actual predecessor/successor.
// It performs no IO, selection mutation, expiry refresh or authority admission.
func (a *RiskPolicyChangeAuthority) SelectPolicy(policy risk.Policy) (RiskPolicySelection, error) {
	if a == nil || !policy.Binding().Valid() {
		return RiskPolicySelection{}, risk.ErrInvalidPolicy
	}
	generation := a.config.Generation
	if policy.Binding() == a.config.Next.Binding() {
		generation++
	} else if policy.Binding() != a.config.Current.Binding() {
		return RiskPolicySelection{}, risk.ErrInvalidPolicy
	}
	return RiskPolicySelection{owner: a, policy: policy, generation: generation}, nil
}

func (a *RiskPolicyChangeAuthority) binding(b identity.CommandBinding) bool {
	if a == nil || b.ValidateFor(identity.RiskPolicyChangeOperation()) != nil || b.ActorKind != authorization.SubjectServiceAccount ||
		b.TenantID != a.config.TenantID || b.RecordID != string(a.config.RiskPolicyID) || b.PolicyID != a.config.PolicyID ||
		b.PolicyVersion != a.config.PolicyVersion || b.CorrelationID != string(b.CommandID) {
		return false
	}
	_, err := identity.ParseSubjectID(string(b.ActorID))
	return err == nil
}

// PrepareChange freezes the actual successor, expected native revision and
// original current service epoch, allocating its independent event exactly once.
// It is not current authorization or proof of a committed selection.
func (a *RiskPolicyChangeAuthority) PrepareChange(b identity.CommandBinding, expected, actorEpoch uint64) (identity.Command, error) {
	if !a.binding(b) || expected == 0 || expected == ^uint64(0) || actorEpoch == 0 {
		return identity.Command{}, risk.ErrInvalidEvidenceExecution
	}
	event, err := identity.NewLifecycleEventID()
	if err != nil {
		return identity.Command{}, err
	}
	current, next := a.config.Current.Binding(), a.config.Next.Binding()
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Operation: identity.RiskPolicyChangeOperation(), Binding: b, Fields: []identity.FeatureField{
		uintField("risk-policy.before-version", current.Version()), uintField("risk-policy.policy-version", next.Version()),
		bytesField("risk-policy.before-settings", current.Digest()), bytesField("risk-policy.settings", next.Digest()),
		uintField("risk-policy.generation", a.config.Generation), textField("risk-policy.digest-key-reference", a.config.DigestKeyReference),
		uintField("risk-policy.digest-key-generation", uint64(a.config.DigestKeyGeneration)), uintField("risk-policy.revision", expected),
		uintField("risk-policy.actor-epoch", actorEpoch), textField("risk-policy.event-id", string(event)),
	}})
}

func (a *RiskPolicyChangeAuthority) decode(c identity.Command) (identity.FeatureCommandSpec, identity.LifecycleEventID, uint64, uint64, error) {
	s, ok := c.Feature()
	if !ok || s.Operation != identity.RiskPolicyChangeOperation() || !a.binding(s.Binding) || len(s.Fields) != 10 {
		return s, "", 0, 0, risk.ErrInvalidEvidenceExecution
	}
	current, next := a.config.Current.Binding(), a.config.Next.Binding()
	beforeSettings, settings := current.Digest(), next.Digest()
	var event identity.LifecycleEventID
	var epoch, before uint64
	for _, field := range s.Fields {
		v := field.Value
		valid := false
		switch field.Name {
		case "risk-policy.before-version":
			valid = v.Kind == identity.FeatureUint64 && v.Uint64 == current.Version()
		case "risk-policy.policy-version":
			valid = v.Kind == identity.FeatureUint64 && v.Uint64 == next.Version()
		case "risk-policy.before-settings":
			valid = v.Kind == identity.FeatureBytes && bytes.Equal(v.Bytes, beforeSettings[:])
		case "risk-policy.settings":
			valid = v.Kind == identity.FeatureBytes && bytes.Equal(v.Bytes, settings[:])
		case "risk-policy.generation":
			valid = v.Kind == identity.FeatureUint64 && v.Uint64 == a.config.Generation
		case "risk-policy.digest-key-reference":
			valid = v.Kind == identity.FeatureText && v.Text == a.config.DigestKeyReference
		case "risk-policy.digest-key-generation":
			valid = v.Kind == identity.FeatureUint64 && v.Uint64 == uint64(a.config.DigestKeyGeneration)
		case "risk-policy.revision":
			valid = v.Kind == identity.FeatureUint64 && v.Uint64 > 0 && v.Uint64 < ^uint64(0)
			before = v.Uint64
		case "risk-policy.actor-epoch":
			valid = v.Kind == identity.FeatureUint64 && v.Uint64 > 0
			epoch = v.Uint64
		case "risk-policy.event-id":
			var err error
			event, err = identity.ParseLifecycleEventID(v.Text)
			valid = v.Kind == identity.FeatureText && err == nil && string(event) != string(s.Binding.CommandID)
		}
		if !valid {
			return s, "", 0, 0, risk.ErrInvalidEvidenceExecution
		}
	}
	return s, event, epoch, before, nil
}

// Descriptor selects only the existing native risk-policy owner participant.
func (*RiskPolicyChangeAuthority) Descriptor() kernel.ContributorDescriptor {
	return kernel.RiskPolicyChangeRegistration().Contributor
}

// FeatureOperations excludes generic configuration, keys and credential flows.
func (*RiskPolicyChangeAuthority) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{identity.RiskPolicyChangeOperation()}
}

// ValidateFeatureCommand binds complete concrete intent and required same-Work
// audit/canonical publication before reservation. It establishes no authority.
func (a *RiskPolicyChangeAuthority) ValidateFeatureCommand(c identity.Command, p kernel.CommandPlan) error {
	s, event, _, before, err := a.decode(c)
	if err != nil || p.Feature == nil || *p.Feature != kernel.RiskPolicyChangeRegistration() || p.SubjectType != "risk_policy" ||
		p.Lifecycle == nil || p.Lifecycle.EventType != string(identity.LifecycleRiskPolicyChangedV1) || p.Lifecycle.EventIndex != 0 ||
		p.Lifecycle.BeforeVersion != before || p.Lifecycle.AfterVersion != before+1 || p.Lifecycle.CanonicalEventID != event || len(p.Audits) != 1 ||
		p.Capability != nil || p.RiskEvidence != nil || p.CommandCounters != nil || p.CaptchaEvidence != nil || p.CaptchaReplayReservation {
		return risk.ErrInvalidEvidenceExecution
	}
	audit := p.Audits[0]
	if audit.EventType != s.Operation.OperationID || audit.SchemaVersion != 1 || !audit.Required || audit.RequiredRecordCount != 1 || audit.RetentionClass != "protected" || audit.RetentionPolicyVersion == 0 {
		return risk.ErrInvalidEvidenceExecution
	}
	return nil
}
