package mfapostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// SecurityKeyActivationPreparation is trusted original activation intent: the
// exact pending factor the verified registration completes and the current
// known factor generation. It is not a client permission or protocol proof.
type SecurityKeyActivationPreparation struct {
	FactorID         string
	AuthorityVersion uint64
	// RequestDigest is the verify request's retained intent. The write
	// records it on the confirmed factor so a committed same-command retry
	// can tell a matching request from a changed one.
	RequestDigest [32]byte
}

// SecurityKeyActivationPrimary is the consumer-owned original session and CSRF
// custody for confirming a pending security key, like TOTPConfirmationPrimary.
// Command frames the exact command; Admit must fence the current original
// session, synchronizer and enrollment provenance in protected Apply, and Check
// repeats that fence in the registered final Check without renewing freshness.
type SecurityKeyActivationPrimary interface {
	Command(identity.CommandBinding, []identity.FeatureField) (identity.Command, error)
	Admit(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command) error
	Check(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command) error
}

// SecurityKeyActivationWrite confirms one pending security-key enrollment with
// the genuine verified registration in the same coordinator Work: it locks the
// factor authority and the exact pending row, records the confirmed credential
// mapping, makes the factor the account's first active factor and applies the
// original WebAuthn registration finalization. It is serial per invocation and
// owns no verifier, transaction, journal or replay engine. The registered MFA
// workflow still owns browser origin, current session/CSRF, risk, the retained
// request digest, audit, lifecycle and commit. This is not a service.
type SecurityKeyActivationWrite struct {
	store      *webauthnpg.Store
	protocol   *webauthnpg.SecurityKeyFinalization
	primary    SecurityKeyActivationPrimary
	r          SecurityKeyActivationPreparation
	tenant     identity.TenantID
	user       identity.UserID
	ceremony   string
	rpID       string
	handle     []byte
	credential []byte
	owner      kernel.FeatureExecutionContributor
	command    identity.Command
	expires    time.Time
	applied    bool
	// recovery marks a recovery-only writer restored from original intent.
	recovery bool
}

func securityKeyActivationOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.security-key-register-verify", SchemaID: "mfa-security-key-register-verify", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// NewSecurityKeyActivationWrite binds the genuine root registration output to
// its original protocol owner and the exact pending factor, without IO. A
// primary passkey, a zero native store, a missing original session primary or
// invalid intent denies.
func NewSecurityKeyActivationWrite(store *webauthnpg.Store, input webauthn.RegistrationTransition, r SecurityKeyActivationPreparation, primary SecurityKeyActivationPrimary) (*SecurityKeyActivationWrite, error) {
	if store == nil || nilEnrollmentPrimary(primary) {
		return nil, invalidAuthority()
	}
	m, err := input.Mutation()
	if err != nil || string(m.Context.ActorID) != string(m.Context.UserID) || m.Context.UserID == "" {
		return nil, invalidAuthority()
	}
	if _, err := identity.ParseCommandID(r.FactorID); err != nil || r.AuthorityVersion == 0 || r.AuthorityVersion >= math.MaxUint64-1 || r.RequestDigest == ([32]byte{}) {
		return nil, invalidAuthority()
	}
	protocol, err := store.SecurityKeyRegistrationFinalization(input)
	if err != nil {
		return nil, err
	}
	return &SecurityKeyActivationWrite{store: store, protocol: protocol, primary: primary, r: r, tenant: m.Context.TenantID, user: m.Context.UserID,
		ceremony: m.Ceremony.ID, rpID: m.Ceremony.Intent.RPID, handle: bytes.Clone(m.Ceremony.Intent.UserHandle), credential: bytes.Clone(m.Credential.ID)}, nil
}

func (p *SecurityKeyActivationWrite) usable() bool {
	return p != nil && p.store != nil && p.protocol != nil && !nilEnrollmentPrimary(p.primary)
}

// Lifecycle is the factor's own version transition: the pending enrollment is
// version 1 and the confirmed factor version 2. The account factor generation
// is a separate field and compare-and-set fence, not the lifecycle.
func (p *SecurityKeyActivationWrite) Lifecycle() (kernel.LifecyclePlan, error) {
	if !p.usable() {
		return kernel.LifecyclePlan{}, invalidAuthority()
	}
	return kernel.LifecyclePlan{EventType: "factor.enrolled.v1", BeforeVersion: 1, AfterVersion: 2}, nil
}

// Fields returns the exact factor scope and the protocol owner's digest.
func (p *SecurityKeyActivationWrite) Fields() ([]identity.FeatureField, error) {
	if !p.usable() {
		return nil, invalidAuthority()
	}
	protocol, err := p.protocol.Fields()
	if err != nil {
		return nil, err
	}
	return append([]identity.FeatureField{
		{Name: "factor.id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: p.r.FactorID}},
		{Name: "factor.method", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "security-key"}},
		{Name: "factor.authority-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.r.AuthorityVersion}},
		{Name: "factor.security-key.request-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: p.r.RequestDigest[:]}},
	}, protocol...), nil
}

func (p *SecurityKeyActivationWrite) binding(c identity.Command) (identity.CommandBinding, error) {
	if !p.usable() {
		return identity.CommandBinding{}, invalidAuthority()
	}
	spec, ok := c.Feature()
	if !ok || spec.Operation != securityKeyActivationOperation() || spec.Binding.TenantID != p.tenant || spec.Binding.UserID != p.user || spec.Binding.RecordID != p.r.FactorID || spec.Binding.ActorKind != authorization.SubjectUser || spec.Binding.ActorID != identity.ActorID(p.user) {
		return identity.CommandBinding{}, invalidAuthority()
	}
	expected, err := p.Fields()
	if err != nil {
		return identity.CommandBinding{}, err
	}
	for _, field := range expected {
		found := false
		for _, got := range spec.Fields {
			if got.Name == field.Name && reflect.DeepEqual(got.Value, field.Value) {
				found = true
				break
			}
		}
		if !found {
			return identity.CommandBinding{}, identity.ForbiddenError{}
		}
	}
	return spec.Binding, nil
}

// Validate checks exact operation, factor, lifecycle and original protocol
// framing without SQL. It grants no authority.
func (p *SecurityKeyActivationWrite) Validate(c identity.Command, plan kernel.CommandPlan) error {
	if _, err := p.binding(c); err != nil {
		return err
	}
	life, err := p.Lifecycle()
	if err != nil || plan.Lifecycle == nil || *plan.Lifecycle != life {
		return invalidAuthority()
	}
	return p.protocol.Validate(c, plan)
}

func (p *SecurityKeyActivationWrite) scope(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command) (identity.CommandBinding, error) {
	if ctx == nil || !p.usable() || owner == nil {
		return identity.CommandBinding{}, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return identity.CommandBinding{}, err
	}
	b, feature, life, err := w.FeatureScope(owner)
	if err != nil {
		return identity.CommandBinding{}, err
	}
	expected, err := p.binding(c)
	if err != nil || b != expected {
		return identity.CommandBinding{}, identity.ForbiddenError{}
	}
	if err := p.Validate(c, kernel.CommandPlan{Feature: &feature, Lifecycle: &life}); err != nil {
		return identity.CommandBinding{}, err
	}
	return b, nil
}

const securityKeyActivationPendingSQL = `SELECT user_id,rp_id,user_handle,created_command_id,expires_at FROM identity_mfa.security_key_enrollments WHERE tenant_id=$1 AND factor_id=$2 FOR UPDATE`

const securityKeyActivationInsertSQL = `INSERT INTO identity_mfa.security_key_factors(tenant_id,user_id,factor_id,row_version,credential_id,authority_before,activation_command_id,activation_purpose,confirmed_at,activation_request_digest) VALUES($1,$2,$3,2,$4,$5::numeric,$6,'identity.mfa.security-key-register-verify',$7,$8)`

// Apply locks the factor authority and the exact pending enrollment created by
// the same protocol ceremony, records the confirmed mapping, activates the
// first factor and applies the original registration finalization in this
// Work. A pending row from another ceremony, user or RP, an expired or already
// confirmed enrollment, a stale generation or an already active factor denies.
// Return every error to the coordinator so all effects roll back together.
func (p *SecurityKeyActivationWrite) Apply(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command) error {
	if !p.usable() || p.applied {
		return invalidAuthority()
	}
	if err := w.RequireFeatureCommand(ctx, owner, c); err != nil {
		return err
	}
	b, err := p.scope(ctx, w, owner, c)
	if err != nil {
		return err
	}
	if err := p.primary.Admit(ctx, w, owner, c); err != nil {
		return err
	}
	if _, err := readKnownEmptyFactors(ctx, w, b, p.user, p.r.AuthorityVersion); err != nil {
		return err
	}
	if err := p.lockPending(ctx, w); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	activation, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil {
		return invalidAuthority()
	}
	n, err := w.Exec(ctx, securityKeyActivationInsertSQL, string(p.tenant), string(p.user), p.r.FactorID, p.credential, strconv.FormatUint(p.r.AuthorityVersion, 10), activation, now, p.r.RequestDigest[:])
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	n, err = w.Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1,active_factors=1 WHERE tenant_id=$1 AND user_id=$2 AND version=$3::numeric AND active_factors=0`, string(p.tenant), string(p.user), strconv.FormatUint(p.r.AuthorityVersion, 10))
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	if err := p.protocol.Apply(ctx, w, owner, c); err != nil {
		return err
	}
	p.applied, p.owner, p.command = true, owner, c
	return p.Check(ctx, w, owner, c)
}

func (p *SecurityKeyActivationWrite) lockPending(ctx context.Context, w kernel.Work) error {
	rows, err := w.Query(ctx, securityKeyActivationPendingSQL, string(p.tenant), p.r.FactorID)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.ForbiddenError{}
	}
	var user, rp string
	var handle, created []byte
	var expires time.Time
	if rows.Scan(&user, &rp, &handle, &created, &expires) != nil || rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	ceremony, err := base64.RawURLEncoding.Strict().DecodeString(p.ceremony)
	if err != nil || user != string(p.user) || rp != p.rpID || !bytes.Equal(handle, p.handle) || !bytes.Equal(created, ceremony) {
		return identity.ForbiddenError{}
	}
	p.expires = expires
	return p.checkTime(ctx, w)
}

func (p *SecurityKeyActivationWrite) checkTime(ctx context.Context, w kernel.Work) error {
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if p.expires.IsZero() || !now.Before(p.expires) {
		return identity.ForbiddenError{}
	}
	return nil
}

// Check retains the original owner, command, protocol finalization and pending
// deadline through the registered final precommit. It never renews authority.
func (p *SecurityKeyActivationWrite) Check(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command) error {
	if !p.usable() || !p.applied || p.owner != owner || p.command != c {
		return invalidAuthority()
	}
	if _, err := p.scope(ctx, w, owner, c); err != nil {
		return err
	}
	if err := p.primary.Check(ctx, w, owner, c); err != nil {
		return err
	}
	if err := p.protocol.Check(ctx, w, owner, c); err != nil {
		return err
	}
	return p.checkTime(ctx, w)
}

// Result returns the verified credential only after the exact commit. Replay,
// unknown and failure reveal nothing and never reactivate a factor.
func (p *SecurityKeyActivationWrite) Result(result identity.CommandResult) (webauthn.Credential, error) {
	if !p.usable() {
		return webauthn.Credential{}, invalidAuthority()
	}
	return p.protocol.Result(result)
}

// Recover reconciles only the original confirmed mapping and protocol
// registration effect. Mixed evidence is unknown, never partial success.
func (p *SecurityKeyActivationWrite) Recover(ctx context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor) (kernel.RecoveryStatus, error) {
	if ctx == nil || p == nil || p.store == nil || owner == nil || !p.recovery && !p.usable() {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	b, feature, life, err := w.FeatureScope(owner)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	expected := kernel.LifecyclePlan{EventType: "factor.enrolled.v1", BeforeVersion: 1, AfterVersion: 2}
	if feature.Contributor != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) || feature.Operation != securityKeyActivationOperation() || life != expected || b.TenantID != p.tenant || b.UserID != p.user || b.RecordID != p.r.FactorID {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	protocol, err := p.store.RecoverSecurityKey(ctx, w, owner)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	activation, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	rows, err := w.Query(ctx, `SELECT factor_id,credential_id FROM identity_mfa.security_key_factors WHERE tenant_id=$1 AND activation_purpose='identity.mfa.security-key-register-verify' AND activation_command_id=$2`, string(p.tenant), activation)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return kernel.RecoveryUnknown, err
		}
		if protocol == kernel.RecoveryNotCommitted {
			return kernel.RecoveryNotCommitted, nil
		}
		return kernel.RecoveryUnknown, nil
	}
	var factor string
	var credential []byte
	if rows.Scan(&factor, &credential) != nil || rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	// A recovery-only writer never saw the verified credential; the factor
	// confirmed by this exact activation command identifies the outcome.
	if factor != p.r.FactorID || !p.recovery && !bytes.Equal(credential, p.credential) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	if protocol == kernel.RecoveryCommitted {
		return kernel.RecoveryCommitted, nil
	}
	return kernel.RecoveryUnknown, nil
}

// newSecurityKeyActivationRecovery restores a recovery-only writer for an
// original verify command of the exact pending factor. It can only Recover.
func newSecurityKeyActivationRecovery(store *webauthnpg.Store, tenant identity.TenantID, user identity.UserID, r SecurityKeyActivationPreparation) *SecurityKeyActivationWrite {
	return &SecurityKeyActivationWrite{store: store, tenant: tenant, user: user, r: r, recovery: true}
}

// Format prevents diagnostics from traversing protocol custody.
func (SecurityKeyActivationWrite) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.SecurityKeyActivationWrite(redacted)"))
}

// MarshalJSON denies implicit protocol export.
func (SecurityKeyActivationWrite) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }

// MarshalText denies implicit protocol export.
func (SecurityKeyActivationWrite) MarshalText() ([]byte, error) { return nil, invalidAuthority() }
