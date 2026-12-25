package mfapostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"reflect"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// SecurityKeyEnrollmentPrimary is the consumer-owned port for the genuine
// selected password/current-session/CSRF adapter. It is not a callback-based
// permission grant. Command and Snapshot retain original provenance; Consume
// must fence current owners and uses the original exact-action proof once in
// the same Work. Check never renews freshness. The public native
// password security-key source returns custody implementing this method set.
type SecurityKeyEnrollmentPrimary interface {
	Command(identity.CommandBinding, []identity.FeatureField) (identity.Command, error)
	Consume(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command) error
	Check(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command) error
	Deadline() (time.Time, error)
	Snapshot() ([]byte, error)
	Original() (session.Session, error)
	Recover(context.Context, kernel.RecoveryWork, kernel.FeatureExecutionContributor) (kernel.RecoveryStatus, error)
}

// SecurityKeyEnrollmentWrite coordinates pending-factor metadata with the
// existing native WebAuthn creation participant. It is serial per invocation;
// copies must not run concurrently. It owns no verifier, transaction, journal,
// replay engine or authority lease. The actual registered MFA workflow must
// independently enforce browser origin, protected risk/counters, request-key
// preparation, required audit/lifecycle and commit. This is not a service.
type SecurityKeyEnrollmentWrite struct {
	pending  PreparedSecurityKeyEnrollment
	store    *webauthnpg.Store
	protocol *webauthnpg.SecurityKeyCreation
	primary  SecurityKeyEnrollmentPrimary
	profiles FactorProfiles
	owner    kernel.FeatureExecutionContributor
	command  identity.Command
	applied  bool
}

func securityKeyEnrollmentOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.security-key-register-options", SchemaID: "mfa-security-key-register-options", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// NewSecurityKeyEnrollmentWrite binds the exact retained root creation to its
// original protocol owner without generation or IO. A primary-passkey input,
// zero native store or missing real primary adapter denies. The caller must
// defer Discard and retain one instance through protected Apply and final Check.
//
// profiles must equal the FactorProfiles given to every other MFA owner;
// SecurityKeys is implied. Pending TOTP, selected OTP and security-key
// enrollments share one live budget of eight per account.
func NewSecurityKeyEnrollmentWrite(pending PreparedSecurityKeyEnrollment, store *webauthnpg.Store, primary SecurityKeyEnrollmentPrimary, profiles FactorProfiles) (*SecurityKeyEnrollmentWrite, error) {
	if pending.state == nil || store == nil || nilEnrollmentPrimary(primary) {
		return nil, invalidAuthority()
	}
	protocol, err := store.SecurityKeyRegistrationCreation(pending.state.creation)
	if err != nil {
		return nil, err
	}
	profiles.SecurityKeys = true
	return &SecurityKeyEnrollmentWrite{pending: pending, store: store, protocol: protocol, primary: primary, profiles: profiles}, nil
}

func (p *SecurityKeyEnrollmentWrite) usable() bool {
	return p.protocolUsable() && !nilEnrollmentPrimary(p.primary)
}

// Pure intent projection/validation is independent of the primary authority
// port. Every effectful operation still requires usable and the live Work.
func (p *SecurityKeyEnrollmentWrite) protocolUsable() bool {
	return p != nil && p.pending.state != nil && p.store != nil && p.protocol != nil
}

// Fields returns owned original factor scope and the protocol owner's opaque
// intent digest. Append these through the genuine primary's Command method;
// neither a digest nor metadata alone grants enrollment permission.
func (p *SecurityKeyEnrollmentWrite) Fields() ([]identity.FeatureField, error) {
	if !p.protocolUsable() {
		return nil, invalidAuthority()
	}
	fields, err := p.pending.Fields()
	if err != nil {
		return nil, err
	}
	protocol, err := p.protocol.Fields()
	if err != nil {
		return nil, err
	}
	return append(fields, protocol...), nil
}

func (p *SecurityKeyEnrollmentWrite) binding(c identity.Command) (identity.CommandBinding, error) {
	if !p.protocolUsable() {
		return identity.CommandBinding{}, invalidAuthority()
	}
	spec, ok := c.Feature()
	m := p.pending.state.metadata
	if !ok || spec.Operation != securityKeyEnrollmentOperation() || spec.Binding.CommandID != m.CreationCommandID || spec.Binding.TenantID != m.TenantID || spec.Binding.UserID != m.UserID || spec.Binding.RecordID != m.FactorID || spec.Binding.ActorKind != authorization.SubjectUser || spec.Binding.ActorID != identity.ActorID(m.UserID) {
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

// Validate checks exact operation, factor, original protocol and lifecycle
// framing without SQL. The enclosing participant retains its own full plan,
// mandatory audit and protected risk declarations; this grants no authority.
func (p *SecurityKeyEnrollmentWrite) Validate(c identity.Command, plan kernel.CommandPlan) error {
	if _, err := p.binding(c); err != nil {
		return err
	}
	return p.protocol.Validate(c, plan)
}

func (p *SecurityKeyEnrollmentWrite) scope(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command) (identity.CommandBinding, error) {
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

func (p *SecurityKeyEnrollmentWrite) checkTime(ctx context.Context, w kernel.Work) error {
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	m := p.pending.state.metadata
	if now.Before(m.CreatedAt) || !now.Before(m.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	return nil
}

// checkPendingBudget counts live pending enrollments under the authority
// lock. The pending deadline is fenced by Apply's trailing Check in the same
// Work, which rolls back the insert, so it is not repeated here.
func (p *SecurityKeyEnrollmentWrite) checkPendingBudget(ctx context.Context, w kernel.Work, b identity.CommandBinding) error {
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	rows, err := w.Query(ctx, `SELECT `+p.profiles.livePendingCountSQL("$3"), string(b.TenantID), string(b.UserID), now)
	if err != nil {
		return err
	}
	defer rows.Close()
	var count int64
	if !rows.Next() || rows.Scan(&count) != nil || rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	if count < 0 || count >= 8 {
		return identity.ForbiddenError{}
	}
	return nil
}

// Generate delegates the sole original challenge generation after acknowledged
// parent reservation/admission, outside SQL. Neither retry nor recovery may call
// it. Both original primary and pending-factor deadlines bound generation; the
// original protocol owner independently fixes its shorter ceremony deadline.
func (p *SecurityKeyEnrollmentWrite) Generate(ctx context.Context, now time.Time) error {
	if ctx == nil || !p.usable() {
		return invalidAuthority()
	}
	deadline, err := p.primary.Deadline()
	if err != nil {
		return err
	}
	m := p.pending.state.metadata
	if now.Before(m.CreatedAt) || !now.Before(m.ExpiresAt) || !now.Before(deadline) {
		return identity.ForbiddenError{}
	}
	return p.protocol.Generate(ctx, now)
}

const securityKeyPendingInsertSQL = `INSERT INTO identity_mfa.security_key_enrollments(tenant_id,user_id,factor_id,row_version,authority_version,rp_id,origin,rp_version,user_handle,created_command_id,created_purpose,created_at,expires_at) VALUES($1,$2,$3,1,$4::numeric,$5,$6,$7::numeric,$8,$9,'identity.mfa.security-key-register-options',$10,$11)`

// Apply consumes the original exact-action proof, creates one pending factor,
// advances the shared factor epoch without activation, and applies the genuine
// protocol creation in this same Work. Return every error to the coordinator;
// a later denial must roll back proof, factor, epoch and protocol together.
func (p *SecurityKeyEnrollmentWrite) Apply(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command) error {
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
	if err := p.primary.Consume(ctx, w, owner, c); err != nil {
		return err
	}
	m := p.pending.state.metadata
	if _, err := readKnownEmptyFactors(ctx, w, b, m.UserID, m.AuthorityVersion); err != nil {
		return err
	}
	if err := p.checkPendingBudget(ctx, w, b); err != nil {
		return err
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil {
		return invalidAuthority()
	}
	n, err := w.Exec(ctx, securityKeyPendingInsertSQL, string(m.TenantID), string(m.UserID), m.FactorID, strconv.FormatUint(m.AuthorityVersion, 10), m.RPID, m.Origin, strconv.FormatUint(m.RPVersion, 10), m.UserHandle, id, m.CreatedAt, m.ExpiresAt)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	n, err = w.Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2 AND version=$3::numeric AND active_factors=0`, string(m.TenantID), string(m.UserID), strconv.FormatUint(m.AuthorityVersion, 10))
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

// Check retains the same original primary, protocol, owner and command through
// the registered final precommit. It needs no Apply-only accessor and never
// renews authority. The exclusive factor/session/protocol locks remain in Work.
func (p *SecurityKeyEnrollmentWrite) Check(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command) error {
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

// Result transfers only the original protocol options after the exact commit.
// Replay/unknown/failure reveal nothing. It cannot activate a factor, issue a
// session or reconstruct fresh options from historical command receipts.
func (p *SecurityKeyEnrollmentWrite) Result(result identity.CommandResult) (webauthn.CeremonyRecord, webauthn.Challenge, error) {
	if !p.usable() {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, invalidAuthority()
	}
	return p.protocol.Result(result)
}

// Discard erases pending native challenge custody. It is safe on zero and does
// not erase durable records or cancel another invocation's protocol state.
func (p *SecurityKeyEnrollmentWrite) Discard() {
	if p != nil && p.protocol != nil {
		p.protocol.Discard()
	}
}

// Recover reconciles only the original pending row, primary one-use marker and
// protocol creation effect under the original recovery Work. Mixed evidence is
// unknown, never a partial success; no current permission or challenge returns.
func (p *SecurityKeyEnrollmentWrite) Recover(ctx context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor) (kernel.RecoveryStatus, error) {
	if ctx == nil || p == nil || p.pending.state == nil || p.store == nil || nilEnrollmentPrimary(p.primary) || owner == nil {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	b, feature, life, err := w.FeatureScope(owner)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	m := p.pending.state.metadata
	if feature.Contributor != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) || feature.Operation != securityKeyEnrollmentOperation() || life != (kernel.LifecyclePlan{EventType: "factor.enrollment-created.v1", BeforeVersion: 0, AfterVersion: 1}) || b.CommandID != m.CreationCommandID || b.TenantID != m.TenantID || b.UserID != m.UserID || b.RecordID != m.FactorID {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	primary, err := p.primary.Recover(ctx, w, owner)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	protocol, err := p.store.RecoverSecurityKey(ctx, w, owner)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	rows, err := w.Query(ctx, `SELECT user_id,factor_id,authority_version::text,rp_id,origin,rp_version::text,user_handle,created_at,expires_at FROM identity_mfa.security_key_enrollments WHERE tenant_id=$1 AND created_purpose='identity.mfa.security-key-register-options' AND created_command_id=$2`, string(m.TenantID), id)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return kernel.RecoveryUnknown, err
		}
		if primary == kernel.RecoveryNotCommitted && protocol == kernel.RecoveryNotCommitted {
			return kernel.RecoveryNotCommitted, nil
		}
		return kernel.RecoveryUnknown, nil
	}
	var user, factor, epoch, rp, origin, rpVersion string
	var handle []byte
	var created, expires time.Time
	if rows.Scan(&user, &factor, &epoch, &rp, &origin, &rpVersion, &handle, &created, &expires) != nil || rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if user != string(m.UserID) || factor != m.FactorID || epoch != strconv.FormatUint(m.AuthorityVersion, 10) || rp != m.RPID || origin != m.Origin || rpVersion != strconv.FormatUint(m.RPVersion, 10) || !bytes.Equal(handle, m.UserHandle) || !created.Equal(m.CreatedAt) || !expires.Equal(m.ExpiresAt) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	if primary == kernel.RecoveryCommitted && protocol == kernel.RecoveryCommitted {
		return kernel.RecoveryCommitted, nil
	}
	return kernel.RecoveryUnknown, nil
}

// newSecurityKeyEnrollmentRecovery restores a recovery-only writer for an
// original options command from its retained metadata. It can only Recover.
func newSecurityKeyEnrollmentRecovery(m PendingSecurityKeyMetadata, store *webauthnpg.Store, primary SecurityKeyEnrollmentPrimary) *SecurityKeyEnrollmentWrite {
	return &SecurityKeyEnrollmentWrite{pending: PreparedSecurityKeyEnrollment{state: &securityKeyPendingEnrollment{metadata: m}}, store: store, primary: primary}
}

// Format prevents diagnostics from traversing native protocol/primary custody.
func (SecurityKeyEnrollmentWrite) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.SecurityKeyEnrollmentWrite(redacted)"))
}

// MarshalJSON denies implicit protocol/primary export.
func (SecurityKeyEnrollmentWrite) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }

// MarshalText denies implicit protocol/primary export.
func (SecurityKeyEnrollmentWrite) MarshalText() ([]byte, error) { return nil, invalidAuthority() }
