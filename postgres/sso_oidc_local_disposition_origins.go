package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"slices"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// SSOOIDCLocalDispositionOrigins selects the native originals of the first
// static OIDC custody lineage, including its original start issuance. Start
// comes from the authenticated terminal envelope's Metadata.Input.Command,
// which retains metadata but deliberately does not retain Plan or Grant.
// Bindings preserve each historical actor; none
// confers current authority. JournalDigests has rotation/enable/disable/callback/
// deletion order, matching the native custody owner's locked snapshot.
type SSOOIDCLocalDispositionOrigins struct {
	OrganizationID, ProviderID                           string
	CascadeID                                            identity.CascadeID
	Generation                                           uint64
	Rotation, Enable, Disable, Deletion, Callback, Start identity.CommandBinding
	CallbackGeneration                                   uint64
	JournalDigests                                       [5][32]byte
}

func oidcLocalDispositionOriginOperation(index int) identity.FeatureOperation {
	if index == 4 {
		return ssoOIDCSigninOperation()
	}
	ids := [...]string{"credentials-rotate", "enable", "disable", "delete"}
	schemas := [...]string{"sso-disabled-static-oidc-credentials-rotate-v1", "sso-static-oidc-enable-v1", "sso-static-oidc-disable-v1", "sso-provider-delete-v1"}
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider." + ids[index], SchemaID: schemas[index], SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func oidcLocalDispositionOriginRegistration(index int) FeatureRegistration {
	d := ContributorDescriptor{Owner: "sso/postgres", ContractID: "identity.sso.providers", Version: 1}
	if index == 0 {
		d.ContractID = "identity.sso.provider-credentials"
	}
	if index == 4 {
		d = ssoOIDCSigninDescriptor()
	}
	return FeatureRegistration{Contributor: d, Operation: oidcLocalDispositionOriginOperation(index)}
}

func (s SSOOIDCLocalDispositionOrigins) bindings() [5]identity.CommandBinding {
	return [5]identity.CommandBinding{s.Rotation, s.Enable, s.Disable, s.Deletion, s.Callback}
}

func (s SSOOIDCLocalDispositionOrigins) matches(spec identity.FeatureCommandSpec) bool {
	if !queryScopeText(s.OrganizationID) || !queryScopeText(s.ProviderID) || s.Generation != 1 || s.CallbackGeneration == 0 {
		return false
	}
	if _, err := identity.ParseCascadeID(string(s.CascadeID)); err != nil {
		return false
	}
	current := spec.Binding
	if current.RecordID != string(s.Callback.CommandID) {
		return false
	}
	seen := map[identity.CommandID]bool{current.CommandID: true}
	for i, b := range s.bindings() {
		if b.ValidateFor(oidcLocalDispositionOriginOperation(i)) != nil || b.TenantID != current.TenantID || seen[b.CommandID] {
			return false
		}
		seen[b.CommandID] = true
		if i < 4 && (b.RecordID != s.ProviderID || b.ActorKind != authorization.SubjectUser || b.ActorID != identity.ActorID(b.UserID)) {
			return false
		}
	}
	if !validSSOOIDCSigninBinding(s.Callback) {
		return false
	}
	if !validOIDCLocalDispositionStartBinding(s.Start, s.Callback) || seen[s.Start.CommandID] {
		return false
	}
	texts := map[string]string{
		"provider.organization": s.OrganizationID, "provider.id": s.ProviderID, "provider.cascade": string(s.CascadeID),
		"oidc-local.rotation": string(s.Rotation.CommandID), "oidc-local.enable": string(s.Enable.CommandID),
		"oidc-local.disable": string(s.Disable.CommandID), "oidc-local.deletion": string(s.Deletion.CommandID), "oidc-local.callback": string(s.Callback.CommandID),
		"oidc-local.start": string(s.Start.CommandID),
	}
	for name, want := range texts {
		if !slices.ContainsFunc(spec.Fields, func(f identity.FeatureField) bool {
			return f.Name == name && f.Value.Kind == identity.FeatureText && f.Value.Text == want
		}) {
			return false
		}
	}
	for name, want := range map[string]uint64{"provider.generation": 1, "oidc-local.callback-generation": s.CallbackGeneration} {
		if !slices.ContainsFunc(spec.Fields, func(f identity.FeatureField) bool {
			return f.Name == name && f.Value.Kind == identity.FeatureUint64 && f.Value.Uint64 == want
		}) {
			return false
		}
	}
	for i, digest := range s.JournalDigests {
		if digest == ([32]byte{}) || !slices.ContainsFunc(spec.Fields, func(f identity.FeatureField) bool {
			return f.Name == "oidc-local.journal-"+strconv.Itoa(i) && f.Value.Kind == identity.FeatureBytes && bytes.Equal(f.Value.Bytes, digest[:])
		}) {
			return false
		}
	}
	return true
}

// RequireSSOOIDCLocalDispositionOrigins recognizes retained committed native
// origins only inside the exact local-erasure Apply/final check transaction.
// It returns no journal, original command, private output, or recovery handle.
// The SSO owner must separately fence current administrator/session/organization
// authority, pending cascade/consumer, deadlines, holds and its full locked
// ciphertext snapshot. This does not authorize or perform erasure or settlement.
//
// Native effect fingerprints are immutable outputs of FeatureCommandIdentity,
// not reconstructed commands or re-HMACs of lost historical bearer/code input.
// The callback additionally requires the original native token deposit, login
// completion, retained keyed claims, committed start/callback receipts and exact
// equality of the frozen native issuance grant and one-use OIDC consumption
// declaration in the same Work. An arbitrary row or generation alone is never
// proof. Missing or changed evidence fails closed and poisons this Work.
func (w Work) RequireSSOOIDCLocalDispositionOrigins(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, scope SSOOIDCLocalDispositionOrigins) error {
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	b, reg, life, err := w.FeatureScope(owner)
	want := FeatureRegistration{Contributor: ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-oidc-local-token-disposition", Version: 1}, Operation: identity.FeatureOperation{
		Owner: "sso", OperationID: "identity.sso.provider-deletion.erase-oidc-token-local", SchemaID: "sso-provider-oidc-local-token-disposition-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential}}
	spec, ok := command.Feature()
	_, commitOwner := owner.(FeatureCommitContributor)
	if err != nil || !ok || !commitOwner || spec.Binding != b || reg != want || life != (LifecyclePlan{EventType: "sso.oidc_token_custody.erased_local.v1", AfterVersion: 1}) ||
		w.state.subjectType != "sso_oidc_local_token_custody" || b.ActorKind != authorization.SubjectUser || b.ActorID != identity.ActorID(b.UserID) ||
		!scope.matches(spec) || w.state.execution == nil || !w.state.execution.coordinator.owns(w) {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	grant, err := w.readOIDCLocalDispositionStartGrant(ctx, scope)
	if err != nil {
		return w.fail(ctx, err)
	}
	for i, original := range scope.bindings() {
		if err := w.requireOIDCLocalDispositionOrigin(ctx, scope, original, i, grant); err != nil {
			return w.fail(ctx, err)
		}
	}
	return nil
}

func (w Work) requireOIDCLocalDispositionOrigin(ctx context.Context, scope SSOOIDCLocalDispositionOrigins, original identity.CommandBinding, index int, grant CapabilityPlan) error {
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(original.CommandID))
	cascade, _ := base64.RawURLEncoding.Strict().DecodeString(string(scope.CascadeID))
	query := oidcLocalDispositionAdminOriginSQL
	if index == 0 {
		query = oidcLocalDispositionRotationOriginSQL
	}
	if index == 4 {
		query = oidcLocalDispositionCallbackOriginSQL
	}
	rows, err := w.Query(ctx, query, key, string(original.TenantID), original.OperationID, string(original.CommandID), scope.OrganizationID, scope.ProviderID, cascade, strconv.FormatUint(scope.CallbackGeneration, 10), original.RecordID, string(scope.Deletion.CommandID))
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
	var observed commandObservation
	var nativeFingerprint, nativeBinding []byte
	var startedGeneration, currentGeneration, depositGeneration, depositCommand string
	defer func() {
		clear(observed.scope)
		clear(observed.fingerprint)
		clear(observed.plan)
		clear(observed.result)
		clear(nativeBinding)
		clear(nativeFingerprint)
	}()
	if err := observed.scan(func(dest ...any) error {
		dest = append(dest, &nativeFingerprint, &nativeBinding)
		if index == 4 {
			dest = append(dest, &startedGeneration, &currentGeneration, &depositGeneration, &depositCommand)
		}
		return rows.Scan(dest...)
	}); err != nil {
		return err
	}
	if rows.Next() {
		return identity.UnavailableError{}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > 1<<32-1 {
		return identity.ForbiddenError{}
	}
	if w.state.execution.coordinator.keys.retained[uint32(observed.fingerprintKeyVersion)] == ([32]byte{}) {
		return identity.UnavailableError{}
	}
	if index == 4 {
		if !oidcLocalDispositionDepositGeneration(original.CommandID, scope.CallbackGeneration, startedGeneration, currentGeneration, depositGeneration, depositCommand) {
			return identity.ForbiddenError{}
		}
		if err := validateOIDCLocalDispositionCallbackGrant(original, observed, grant); err != nil {
			return err
		}
	}
	return validateOIDCLocalDispositionOrigin(original, index, scope.JournalDigests, observed, nativeFingerprint, nativeBinding)
}

func validateOIDCLocalDispositionCallbackGrant(original identity.CommandBinding, observed commandObservation, grant CapabilityPlan) error {
	op := ssoOIDCSigninOperation()
	plan, preparation, err := observedCommandPlan(original, &op, observed)
	if err != nil || preparation || !validOIDCLocalDispositionOriginPlan(4, plan) || plan.Capability == nil || *plan.Capability != grant {
		return identity.ForbiddenError{}
	}
	return nil
}

func validOIDCLocalDispositionStartBinding(start, callback identity.CommandBinding) bool {
	if start.ValidateFor(ssoOIDCStartOperation()) != nil || start.RecordID != string(start.CommandID) || start.CommandID == callback.CommandID {
		return false
	}
	// This is the native providerLoginTokenCallback mapping over authenticated
	// original metadata, never over the current administrator's binding.
	want := start
	op := ssoOIDCSigninOperation()
	want.CommandID, want.CorrelationID = callback.CommandID, string(callback.CommandID)
	want.OperationID, want.SchemaID, want.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	return want == callback && validSSOOIDCSigninBinding(callback)
}

func (w Work) readOIDCLocalDispositionStartGrant(ctx context.Context, s SSOOIDCLocalDispositionOrigins) (CapabilityPlan, error) {
	var zero CapabilityPlan
	key, _ := base64.RawURLEncoding.Strict().DecodeString(string(s.Start.CommandID))
	cascade, _ := base64.RawURLEncoding.Strict().DecodeString(string(s.CascadeID))
	rows, err := w.Query(ctx, oidcLocalDispositionStartOriginSQL, key, string(s.Start.TenantID), s.Start.OperationID, string(s.Start.CommandID),
		s.OrganizationID, s.ProviderID, cascade, strconv.FormatUint(s.CallbackGeneration, 10), string(s.Callback.CommandID), string(s.Deletion.CommandID))
	if err != nil {
		return zero, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return zero, err
		}
		return zero, identity.ForbiddenError{}
	}
	var observed commandObservation
	var startedGeneration, currentGeneration, depositGeneration, depositCommand string
	defer func() {
		clear(observed.scope)
		clear(observed.plan)
		clear(observed.result)
		clear(observed.fingerprint)
	}()
	if err := observed.scan(func(dest ...any) error {
		return rows.Scan(append(dest, &startedGeneration, &currentGeneration, &depositGeneration, &depositCommand)...)
	}); err != nil {
		return zero, err
	}
	if rows.Next() {
		return zero, identity.UnavailableError{}
	}
	if err := rows.Err(); err != nil {
		return zero, err
	}
	if !oidcLocalDispositionDepositGeneration(s.Callback.CommandID, s.CallbackGeneration, startedGeneration, currentGeneration, depositGeneration, depositCommand) {
		return zero, identity.ForbiddenError{}
	}
	if observed.fingerprintKeyVersion < 1 || observed.fingerprintKeyVersion > 1<<32-1 {
		return zero, identity.ForbiddenError{}
	}
	if w.state.execution.coordinator.keys.retained[uint32(observed.fingerprintKeyVersion)] == ([32]byte{}) {
		return zero, identity.UnavailableError{}
	}
	return validateOIDCLocalDispositionStartGrant(s.Start, s.Callback, observed)
}

func oidcLocalDispositionDepositGeneration(callback identity.CommandID, expected uint64, started, current, deposit, origin string) bool {
	if expected == 0 || origin != string(callback) {
		return false
	}
	original := strconv.FormatUint(expected, 10)
	if started != original || deposit != original {
		return false
	}
	active, err := strconv.ParseUint(current, 10, 64)
	// The native preparation trigger preserves the non-NULL started marker
	// and enforces its relationship to journal generation. Current committed
	// ownership is validated separately by the native receipt/plan checks;
	// takeover must not renew this deposit's immutable output provenance.
	return err == nil && active != 0 && strconv.FormatUint(active, 10) == current
}

func validateOIDCLocalDispositionStartGrant(start, callback identity.CommandBinding, o commandObservation) (CapabilityPlan, error) {
	var zero CapabilityPlan
	deny := identity.ForbiddenError{}
	if !validOIDCLocalDispositionStartBinding(start, callback) || o.retired || o.tenant != string(start.TenantID) || o.purpose != start.OperationID ||
		o.state == nil || *o.state != "committed" || o.class == nil || *o.class != "committed" || len(o.fingerprint) != 32 || bytes.Equal(o.fingerprint, make([]byte, 32)) {
		return zero, deny
	}
	b, op, err := decodeObservedScope(o.scope)
	if err != nil || b != start || op == nil || *op != ssoOIDCStartOperation() {
		return zero, deny
	}
	p, preparation, err := observedCommandPlan(b, op, o)
	if err != nil || preparation || !validOIDCLocalDispositionStartPlan(b, p) {
		return zero, deny
	}
	result, err := commandReceipt(oidcLocalDispositionRecoveryQuery(start), o, nil)
	if err != nil || result.Binding != start || result.Outcome != identity.CommitOutcomeCommitted || result.AuditEventID == "" || result.Feature == nil ||
		*result.Feature != (identity.FeatureReceipt{Operation: *op, AfterVersion: 1}) {
		return zero, deny
	}
	return p.CapabilityIssuance.Grants[0], nil
}

func validOIDCLocalDispositionStartPlan(b identity.CommandBinding, p CommandPlan) bool {
	if !validSSOEnterpriseStart(b, p) || p.Feature == nil || p.Feature.Operation != ssoOIDCStartOperation() ||
		p.CapabilityIssuance == nil || len(p.CapabilityIssuance.Grants) != 1 || len(p.Audits) != 1 {
		return false
	}
	a := p.Audits[0]
	if a.EventType != "identity.sso.login" || a.SchemaVersion != 1 || a.EventIndex != 0 || !a.Required || a.RequiredRecordCount != 1 ||
		a.MaxRecordBytes != 16384 || a.MaxAggregateBytes != 16384 || a.RetentionPolicyVersion != 1 || a.RetentionClass != "protected" || a.BindingDigest == ([32]byte{}) {
		return false
	}
	reg := FeatureRegistration{Contributor: ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.oidc-login-start", Version: 1}, Operation: ssoOIDCStartOperation()}
	life := LifecyclePlan{EventType: "oauth.rp_transaction.created.v1", AfterVersion: 1}
	want := CommandPlan{Contributors: []ContributorDescriptor{
		{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1},
		{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
		{Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1}, reg.Contributor,
		{Owner: "capability/postgres", ContractID: "capability.issuance", Version: 1},
	}, Feature: &reg, SubjectType: "sso_login_transaction", Lifecycle: &life, Audits: []AuditPlan{a}, CapabilityIssuance: p.CapabilityIssuance, Digest: p.Digest}
	return reflect.DeepEqual(p, want)
}

func validateOIDCLocalDispositionOrigin(original identity.CommandBinding, index int, digests [5][32]byte, observed commandObservation, nativeFingerprint, nativeBinding []byte) error {
	deny := identity.ForbiddenError{}
	if observed.retired || observed.state == nil || *observed.state != "committed" || observed.class == nil || *observed.class != "committed" ||
		observed.tenant != string(original.TenantID) || observed.purpose != original.OperationID || len(observed.fingerprint) != 32 || bytes.Equal(observed.fingerprint, make([]byte, 32)) {
		return deny
	}
	if index < 4 {
		// Native JSON deliberately uses a plain binding alias, not its redacted
		// public serialization. Compare exact canonical stored bytes.
		type storedBinding identity.CommandBinding
		expected, err := json.Marshal(storedBinding(original))
		if err != nil || !bytes.Equal(expected, nativeBinding) || !bytes.Equal(nativeFingerprint, observed.fingerprint) {
			return deny
		}
	}
	b, op, err := decodeObservedScope(observed.scope)
	if err != nil || b != original || op == nil || *op != oidcLocalDispositionOriginOperation(index) {
		return deny
	}
	plan, preparation, err := observedCommandPlan(b, op, observed)
	if err != nil || preparation || !validOIDCLocalDispositionOriginPlan(index, plan) {
		return deny
	}
	result, err := commandReceipt(oidcLocalDispositionRecoveryQuery(original), observed, nil)
	if err != nil || result.Binding != original || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.AuditEventID == "" ||
		*result.Feature != (identity.FeatureReceipt{Operation: *op, BeforeVersion: plan.Lifecycle.BeforeVersion, AfterVersion: plan.Lifecycle.AfterVersion}) {
		return deny
	}
	digestIndex := index
	if index == 3 {
		digestIndex = 4
	}
	if index == 4 {
		digestIndex = 3
	}
	if sha256.Sum256(observed.result) != digests[digestIndex] {
		return deny
	}
	return nil
}

func validOIDCLocalDispositionOriginPlan(index int, p CommandPlan) bool {
	reg := oidcLocalDispositionOriginRegistration(index)
	if p.Feature == nil || *p.Feature != reg || p.Lifecycle == nil || len(p.Audits) != 1 {
		return false
	}
	if index == 4 {
		// observedCommandPlan already decodes the closed one-use enterprise
		// consumption envelope against this original binding and fingerprint.
		return p.SubjectType == "sso_login_transaction" && providerSigninPreparation(p) && p.CommandCounters == nil &&
			*p.Lifecycle == (LifecyclePlan{EventType: "session.created.v1", BeforeVersion: 1, AfterVersion: 2})
	}
	events := [...]string{"sso.provider_credentials_rotated.v1", "sso.provider_enabled.v1", "enterprise_provider.disabled.v1", "enterprise_provider.deletion_requested.v1"}
	life := LifecyclePlan{EventType: events[index], BeforeVersion: uint64(index + 1), AfterVersion: uint64(index + 2)}
	a := p.Audits[0]
	if a.EventType != reg.Operation.OperationID || a.EventIndex != 0 || a.SchemaVersion != 1 || !a.Required || a.RequiredRecordCount != 1 ||
		a.MaxRecordBytes != 16384 || a.MaxAggregateBytes != 16384 || a.RetentionPolicyVersion != 1 || a.RetentionClass != "protected" || a.BindingDigest == ([32]byte{}) || p.CommandCounters == nil {
		return false
	}
	want := CommandPlan{Contributors: []ContributorDescriptor{
		{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1},
		{Owner: "identity/risk/postgres", ContractID: "identity.risk.store", Version: 1},
		{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
		{Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1}, reg.Contributor,
	}, Feature: &reg, SubjectType: "sso_provider", Lifecycle: &life, CommandCounters: p.CommandCounters, Audits: []AuditPlan{a}, Digest: p.Digest}
	return reflect.DeepEqual(p, want)
}

const oidcLocalDispositionOriginProjectionSQL = `SELECT k.tenant_id::text,k.purpose,k.safe_fields,k.retired,
j.state,j.lease_until,clock_timestamp(),j.result_version,j.terminal_class,j.result,j.command_plan,k.fingerprint,k.fingerprint_key_version,`

const oidcLocalDispositionOriginJoinSQL = `
FROM identity.identity_command_id_claims k JOIN identity.commands j
ON (j.command_id,j.tenant_id,j.purpose)=(k.command_id,k.tenant_id,k.purpose)`

// Select original start through this deposit's native login FK and exact
// callback journal generation. Its final committed issuance plan, not the
// metadata-only terminal envelope, owns the grant compared with consumption.
const oidcLocalDispositionStartOriginSQL = `SELECT k.tenant_id::text,k.purpose,k.safe_fields,k.retired,
j.state,j.lease_until,clock_timestamp(),j.result_version,j.terminal_class,j.result,j.command_plan,k.fingerprint,k.fingerprint_key_version,
jc.preparation_started_generation::text,jc.generation::text,v.callback_generation::text,v.callback_command_id` + oidcLocalDispositionOriginJoinSQL + `
JOIN sso_providers.provider_login_token_sets v ON v.tenant_id=k.tenant_id AND v.start_command_id=$4 AND v.callback_command_id=$9
JOIN sso_providers.login_transactions l ON (l.tenant_id,l.organization_id,l.provider_id,l.start_command_id,l.callback_command_id)=
(v.tenant_id,v.organization_id,v.provider_id,v.start_command_id,v.callback_command_id)
JOIN identity.commands jc ON jc.command_id=v.origin_command_id AND jc.tenant_id=k.tenant_id AND jc.purpose='identity.sso.oidc-callback'
JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=$7 AND c.generation=1 AND c.command_id=$10 AND c.aggregate_version=5
JOIN sso_providers.command_effects de ON de.command_id=c.command_id AND de.tenant_id=k.tenant_id AND de.organization_id=$5 AND de.provider_id=$6
WHERE k.command_id=$1 AND k.tenant_id=$2 AND k.purpose=$3 AND k.purpose='identity.sso.signin-start'
AND v.organization_id=$5 AND v.provider_id=$6 AND v.callback_generation=$8::numeric AND jc.preparation_started_generation=v.callback_generation
AND jc.command_id=decode(translate($9,'-_','+/')||'==','base64') AND jc.state='committed'
AND v.origin_operation=jc.purpose AND v.provider_version=3 AND v.credential_generation=1 AND v.token_version=1
AND l.protocol='oidc' AND l.provider_version=3 AND l.credential_generation=1 AND l.mapping_version=v.mapping_version
AND l.completed_at IS NOT NULL AND l.verifier_envelope IS NULL
FOR SHARE OF k,j,v,l,jc,c,de`

// Fixed primary-key reads; the source effect is created by the original native
// Apply using FeatureCommandIdentity. Its fingerprint authenticates linkage to
// that exact keyed claim without inventing the lost original bearer or cookie.
const oidcLocalDispositionAdminOriginSQL = oidcLocalDispositionOriginProjectionSQL + `e.fingerprint,e.binding` + oidcLocalDispositionOriginJoinSQL + `
JOIN sso_providers.command_effects e ON e.command_id=$4 AND e.tenant_id=k.tenant_id
JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=$7 AND c.generation=1
JOIN sso_providers.command_effects de ON de.command_id=c.command_id AND de.tenant_id=k.tenant_id AND de.organization_id=$5 AND de.provider_id=$6
WHERE k.command_id=$1 AND k.tenant_id=$2 AND k.purpose=$3
AND e.organization_id=$5 AND e.provider_id=$6 AND e.fingerprint=k.fingerprint AND e.generation=j.generation
AND e.provider_id=$9 AND c.command_id=$10 AND c.aggregate_version=5 AND $8::numeric>0
FOR SHARE OF k,j,e,c,de`

const oidcLocalDispositionRotationOriginSQL = oidcLocalDispositionOriginProjectionSQL + `e.fingerprint,e.binding` + oidcLocalDispositionOriginJoinSQL + `
JOIN sso_providers.credential_effects e ON e.command_id=$4 AND e.tenant_id=k.tenant_id
JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=$7 AND c.generation=1
JOIN sso_providers.command_effects de ON de.command_id=c.command_id AND de.tenant_id=k.tenant_id AND de.organization_id=$5 AND de.provider_id=$6
WHERE k.command_id=$1 AND k.tenant_id=$2 AND k.purpose=$3
AND e.organization_id=$5 AND e.provider_id=$6 AND e.fingerprint=k.fingerprint AND e.generation=j.generation
AND e.provider_id=$9 AND c.command_id=$10 AND c.aggregate_version=5 AND $8::numeric>0
FOR SHARE OF k,j,e,c,de`

// The selected deposit is written only after native Apply checks the exact
// retained FeaturePreparationOutput, SSOOIDCSigninConsumption, provider account,
// original login wire and callback identity in this same original transaction.
// The committed frozen plan must still decode its one-use OIDC state; a foreign
// protocol, proof-free plan or merely matching generation cannot satisfy it.
const oidcLocalDispositionCallbackOriginSQL = oidcLocalDispositionOriginProjectionSQL + `NULL::bytea,NULL::bytea,
j.preparation_started_generation::text,j.generation::text,v.callback_generation::text,v.callback_command_id` + oidcLocalDispositionOriginJoinSQL + `
JOIN sso_providers.provider_login_token_sets v ON v.tenant_id=k.tenant_id AND v.callback_command_id=$4 AND v.origin_command_id=j.command_id
JOIN sso_providers.login_transactions l ON (l.tenant_id,l.organization_id,l.provider_id,l.start_command_id,l.callback_command_id)=
(v.tenant_id,v.organization_id,v.provider_id,v.start_command_id,v.callback_command_id)
JOIN sso_providers.provider_deletion_cascades c ON c.cascade_id=$7 AND c.generation=1
JOIN sso_providers.command_effects de ON de.command_id=c.command_id AND de.tenant_id=k.tenant_id AND de.organization_id=$5 AND de.provider_id=$6
WHERE k.command_id=$1 AND k.tenant_id=$2 AND k.purpose=$3 AND k.purpose='identity.sso.oidc-callback'
AND v.organization_id=$5 AND v.provider_id=$6 AND v.callback_generation=$8::numeric AND j.preparation_started_generation=v.callback_generation
AND v.origin_operation=k.purpose AND v.provider_version=3 AND v.credential_generation=1 AND v.token_version=1
AND l.protocol='oidc' AND l.provider_version=3 AND l.credential_generation=1 AND l.mapping_version=v.mapping_version
AND l.completed_at IS NOT NULL AND l.verifier_envelope IS NULL
AND v.start_command_id=$9 AND c.command_id=$10 AND c.aggregate_version=5
FOR SHARE OF k,j,v,l,c,de`

// Preserve the original anonymous flow as well as the existing exact recovery
// scope. Historical OIDC start and callback are not creation-owner commands.
func oidcLocalDispositionRecoveryQuery(binding identity.CommandBinding) identity.RecoveryQuery {
	query := creationRecoveryQuery(binding)
	query.AnonymousFlowID = binding.AnonymousFlowID
	return query
}
