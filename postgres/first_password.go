package postgres

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// FirstPasswordRegistration selects the existing password owner for initial
// password creation on an existing user. It grants no authentication or OTP
// authority and cannot select signup, replacement or password recovery.
func FirstPasswordRegistration() FeatureRegistration {
	return FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1},
		Operation:   identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.set", SchemaID: "password-set", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	}
}

// FirstPasswordIntent binds the new non-secret password reference and original
// existing-user security epochs. The reference starts at one; the independent
// user, identifier and credential epochs remain unchanged. No verifier, source
// authentication, fresh-action proof or permission belongs in this projection.
type FirstPasswordIntent struct {
	Credential identity.CredentialRef
	Authority  UserAuthorityAdmission
}

// Format omits correlated credential and authority metadata.
func (FirstPasswordIntent) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.FirstPasswordIntent(redacted)")
}

// MarshalJSON rejects correlated admission serialization.
func (FirstPasswordIntent) MarshalJSON() ([]byte, error) { return nil, invalidFirstPassword() }

// FirstPasswordContributor is the closed native initial-password participant.
// Its pure mapping must agree with the entire frozen kernel intent. The native
// Apply owns original authentication, fresh OTP/action, factor, policy, absent
// password material and its insert in this SAME Work. CheckFeatureCommit must
// repeat original proof/current admission and material checks without renewal.
// Implementing this trusted composition contract is not user authorization.
type FirstPasswordContributor interface {
	FeatureCommitContributor
	FirstPassword(identity.Command) (FirstPasswordIntent, error)
}

func invalidFirstPassword() error { return identity.InvalidInputError{Field: "first_password"} }

// FirstPasswordFields returns owned canonical metadata for the exact native
// first-password command. Include every field unchanged before fingerprinting;
// it carries no password, hash, proof or permission and performs no IO.
func FirstPasswordFields(i FirstPasswordIntent) ([]identity.FeatureField, error) {
	c, a := i.Credential, i.Authority
	if c.Validate(c.TenantID, c.UserID) != nil || c.Kind != identity.CredentialPassword || c.Owner != "identity/password" || c.Version != 1 || a.UserAuthorityVersion == 0 || a.IdentifierAuthorityVersion == 0 || a.CredentialAuthorityVersion == 0 {
		return nil, invalidFirstPassword()
	}
	text := func(n, value string) identity.FeatureField {
		return identity.FeatureField{Name: "first-password." + n, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	number := func(n string, value uint64) identity.FeatureField {
		return identity.FeatureField{Name: "first-password." + n, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}}
	}
	return []identity.FeatureField{text("id", string(c.ID)), text("tenant", string(c.TenantID)), text("user", string(c.UserID)), text("owner", c.Owner), number("kind", uint64(c.Kind)), number("version", c.Version), number("user-authority", a.UserAuthorityVersion), number("identifier-authority", a.IdentifierAuthorityVersion), number("credential-authority", a.CredentialAuthorityVersion)}, nil
}

func decodeFirstPassword(s identity.FeatureCommandSpec) (FirstPasswordIntent, error) {
	values := make(map[string]identity.FeatureValue, 9)
	for _, f := range s.Fields {
		if !strings.HasPrefix(f.Name, "first-password.") {
			continue
		}
		if _, duplicate := values[f.Name]; duplicate {
			return FirstPasswordIntent{}, invalidFirstPassword()
		}
		values[f.Name] = f.Value
	}
	v := func(n string) identity.FeatureValue { return values["first-password."+n] }
	// Do not narrow a stored integer into CredentialKind before canonical
	// comparison: an unknown full-width kind must never alias password.
	i := FirstPasswordIntent{
		Credential: identity.CredentialRef{
			ID: identity.CredentialID(v("id").Text), TenantID: identity.TenantID(v("tenant").Text),
			UserID: identity.UserID(v("user").Text), Owner: v("owner").Text,
			Kind: identity.CredentialPassword, Version: v("version").Uint64,
		},
		Authority: UserAuthorityAdmission{
			UserAuthorityVersion:       v("user-authority").Uint64,
			IdentifierAuthorityVersion: v("identifier-authority").Uint64,
			CredentialAuthorityVersion: v("credential-authority").Uint64,
		},
	}
	expected, err := FirstPasswordFields(i)
	if err != nil || len(values) != len(expected) || !initialPasswordOperation(s.Operation) || s.Binding.ValidateFor(s.Operation) != nil {
		return FirstPasswordIntent{}, invalidFirstPassword()
	}
	if s.Binding.TenantID != i.Credential.TenantID || s.Binding.UserID != i.Credential.UserID || s.Binding.RecordID != string(i.Credential.ID) {
		return FirstPasswordIntent{}, invalidFirstPassword()
	}
	if s.Binding.ActorKind != authorization.SubjectUser || string(s.Binding.ActorID) != string(s.Binding.UserID) {
		return FirstPasswordIntent{}, invalidFirstPassword()
	}
	for _, f := range expected {
		actual, ok := values[f.Name]
		if !ok || actual.Kind != f.Value.Kind || actual.Text != f.Value.Text || actual.Uint64 != f.Value.Uint64 || actual.Int64 != 0 || actual.Bool || actual.Bytes != nil || actual.Time != (time.Time{}) {
			return FirstPasswordIntent{}, invalidFirstPassword()
		}
	}
	return i, nil
}

func firstPasswordCommand(p FirstPasswordContributor, command identity.Command, plan CommandPlan) (FirstPasswordIntent, error) {
	s, ok := commandFeature(command)
	r := FirstPasswordRegistration()
	if ok && s.Operation == identity.OAuthFirstPasswordOperation() {
		r = OAuthFirstPasswordRegistration()
		if _, ok := p.(OAuthFirstPasswordContributor); !ok || !validOAuthFirstPasswordPlan(plan) {
			return FirstPasswordIntent{}, invalidFirstPassword()
		}
	}
	if !ok || plan.Feature == nil || *plan.Feature != r || s.Operation != r.Operation || p.Descriptor() != r.Contributor {
		return FirstPasswordIntent{}, invalidFirstPassword()
	}
	if plan.SubjectType != "credential" || plan.Lifecycle == nil || *plan.Lifecycle != (LifecyclePlan{EventType: "password.set.v1", AfterVersion: 1}) {
		return FirstPasswordIntent{}, invalidFirstPassword()
	}
	if plan.Capability != nil || plan.CapabilityIssuance != nil || plan.Delivery != nil || len(plan.Audits) == 0 {
		return FirstPasswordIntent{}, invalidFirstPassword()
	}
	i, err := decodeFirstPassword(s)
	if err != nil {
		return FirstPasswordIntent{}, err
	}
	native, err := p.FirstPassword(command)
	if err != nil || native != i {
		return FirstPasswordIntent{}, invalidFirstPassword()
	}
	for _, audit := range plan.Audits {
		if audit.RetentionClass != "protected" {
			return FirstPasswordIntent{}, invalidFirstPassword()
		}
	}
	return i, nil
}

type firstPasswordProgress struct {
	owner         FirstPasswordContributor
	command       identity.Command
	intent        FirstPasswordIntent
	oauth         bool
	proofConsumed bool
	created       bool
}

func prepareFirstPassword(ctx context.Context, w Work, command identity.Command, p FeatureExecutionContributor) error {
	native, ok := p.(FirstPasswordContributor)
	if !ok || w.state.firstPassword != nil {
		return w.fail(ctx, invalidFirstPassword())
	}
	i, err := firstPasswordCommand(native, command, w.state.execution.reservation.plan.snapshot())
	if err != nil {
		return w.fail(ctx, err)
	}
	// Acquire the user's exclusive authority lock BEFORE OTP or native shared
	// admission. Two creators must not both acquire share locks then upgrade.
	b := w.state.binding
	rows, err := w.Query(ctx, `SELECT status,authority_version::text,identifier_version::text,credential_version::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE`, string(b.TenantID), string(b.UserID))
	if err != nil {
		return err
	}
	if !rows.Next() {
		err := rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		return w.fail(ctx, identity.ForbiddenError{})
	}
	var status string
	var epochs [3]string
	err = rows.Scan(&status, &epochs[0], &epochs[1], &epochs[2])
	if err != nil {
		rows.Close()
		return err
	}
	if rows.Next() {
		rows.Close()
		return w.fail(ctx, identity.UnavailableError{})
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	want := [3]uint64{i.Authority.UserAuthorityVersion, i.Authority.IdentifierAuthorityVersion, i.Authority.CredentialAuthorityVersion}
	for n, raw := range epochs {
		value, parseErr := strconv.ParseUint(raw, 10, 64)
		if parseErr != nil || value == 0 || strconv.FormatUint(value, 10) != raw {
			return w.fail(ctx, identity.UnavailableError{})
		}
		if value != want[n] {
			return w.fail(ctx, identity.ForbiddenError{})
		}
	}
	if status != string(identity.StatusActive) {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	// The exclusive user lock serializes all coordinated credential writers.
	// Disabled/expired references are retained history, never a first password;
	// checking all IDs prevents changing the target to bypass that predecessor.
	rows, err = w.Query(ctx, `SELECT EXISTS(SELECT 1 FROM identity.credential_references WHERE tenant_id=$1 AND user_id=$2 AND (kind=1 OR credential_id=$3))`, string(b.TenantID), string(b.UserID), string(i.Credential.ID))
	if err != nil {
		return err
	}
	var exists bool
	if !rows.Next() || rows.Scan(&exists) != nil || rows.Next() || rows.Err() != nil {
		rows.Close()
		return w.fail(ctx, identity.UnavailableError{})
	}
	rows.Close()
	if exists {
		return w.fail(ctx, identity.ConflictError{})
	}
	w.state.firstPassword = &firstPasswordProgress{owner: native, command: command, intent: i, oauth: w.state.feature.Operation == identity.OAuthFirstPasswordOperation()}
	return nil
}

// CreateFirstPasswordCredential inserts only an enabled version-one kernel
// password reference in the exact registered native first-password Apply. The
// coordinator must already have locked the real active user and verified all
// original security epochs and absence of EVERY password reference. Disabled,
// expired or differently named password references deny without reactivation.
// The native owner must first establish original authentication and fresh-action
// authority, then persist its absent verifier in this SAME Work. No generic SQL
// gateway, session change, epoch advance, secret output or separate commit is
// created. Success is provisional; required native final checks, audit/outbox
// and the original coordinator journal remain the only durability authority.
// Foreign, substituted and repeated calls poison Work, even if ignored.
func (w Work) CreateFirstPasswordCredential(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, intent FirstPasswordIntent) error {
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	p := w.state.firstPassword
	if p == nil || p.created || p.oauth && !p.proofConsumed || !sameParticipant(p.owner, owner) || p.command != command || p.intent != intent {
		return w.fail(ctx, invalidFirstPassword())
	}
	c := intent.Credential
	n, err := w.Exec(ctx, `INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,$2,$3,1,'identity/password',1,true) ON CONFLICT(tenant_id,user_id,credential_id) DO NOTHING`, string(c.TenantID), string(c.UserID), string(c.ID))
	if err != nil {
		return err
	}
	if n != 1 {
		return w.fail(ctx, identity.ConflictError{})
	}
	p.created = true
	return nil
}

func (w Work) checkFirstPasswordFinal() error {
	if w.state.feature == nil || !initialPasswordOperation(w.state.feature.Operation) {
		return nil
	}
	p := w.state.firstPassword
	if p == nil || !p.created || p.oauth && !p.proofConsumed {
		return w.fail(w.state.ctx, invalidFirstPassword())
	}
	i := p.intent
	_, err := w.requireActiveCredential(w.state.ctx, w.state.binding, CredentialAdmission{Credential: i.Credential, UserAuthorityVersion: i.Authority.UserAuthorityVersion, IdentifierAuthorityVersion: i.Authority.IdentifierAuthorityVersion, CredentialAuthorityVersion: i.Authority.CredentialAuthorityVersion})
	return err
}
