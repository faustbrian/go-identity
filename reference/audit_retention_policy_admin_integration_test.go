//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func TestReferencePostgresAuthenticatedKeyedAuditRetentionPolicyAdministration(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, auditRetentionPolicyAdmin: true,
	}, true)
}

const referenceAuditPolicyKeyNamespace = "reference-audit-retention-policy-administration"

// This policy is local to the selected native operator, not the registration
// graph. Receipt reads admit only this actor's deployment-policy commands.
type referenceAuditRetentionAdministrationPolicy struct {
	actor    identity.UserID
	revision authorization.Revision
}

func (p referenceAuditRetentionAdministrationPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	decision := authorization.Decision{Outcome: authorization.Deny, Revision: p.revision}
	if err := ctx.Err(); err != nil {
		return decision, err
	}
	r := c.Request
	operation := kernel.AuditRetentionPolicyUpdateRegistration().Operation.OperationID
	if p.actor == "" || c.PolicyRevision != p.revision || r.Tenant != otpTenant || r.Subject.Kind != authorization.SubjectUser ||
		r.Subject.ID != authorization.SubjectID(p.actor) || r.Action != authorization.Action(operation) {
		return decision, nil
	}
	allowed := false
	switch r.Resource.Type {
	case "audit_retention_policy":
		allowed = r.Resource.ID == "deployment"
	case "identity.request-admission":
		admission, _ := r.Resource.Attributes["identity.request.admission"].Bool()
		method, _ := r.Resource.Attributes["identity.request.method"].String()
		namespace, _ := r.Resource.Attributes["identity.request.namespace"].String()
		allowed = r.Resource.ID == authorization.ResourceID(operation) && admission && method == "POST" && namespace == referenceAuditPolicyKeyNamespace
	case "identity.user":
		observation, _ := r.Resource.Attributes["identity.command.read-admission"].Bool()
		recovery, _ := r.Resource.Attributes["identity.command.recovery"].Bool()
		record, _ := r.Resource.Attributes["identity.command.record-id"].String()
		command, _ := r.Resource.Attributes["identity.command.id"].String()
		allowed = r.Resource.ID == authorization.ResourceID(p.actor) && observation != recovery && record == "deployment" && command != ""
	}
	if allowed {
		decision.Outcome = authorization.Allow
	}
	return decision, nil
}

func proveReferenceAuditRetentionPolicyAdministrator(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, selected *referenceAuditRetentionAdministrationPolicy, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	if c.Session == nil || c.PasswordSignin == nil || c.PasswordSignin.TOTP == nil || c.OTP == nil {
		t.Fatal("audit policy witness requires the genuine password/TOTP graph")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	actorCookies, actorCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "audit-policy-administrator")
	actor := organizationHumanFromSession(t, ctx, sessions, actorCookies, actorCSRF)
	otherCookies, otherCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "audit-policy-unauthorized")
	other := organizationHumanFromSession(t, ctx, sessions, otherCookies, otherCSRF)
	passwordOnly := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "audit-policy-password-only")
	if actor.user == other.user || actor.user == passwordOnly.user || other.user == passwordOnly.user {
		t.Fatal("audit policy witness requires independent genuine identities")
	}
	if selected == nil {
		t.Fatal("public Reference audit policy operator was not explicitly selected")
	}
	selected.actor = actor.user
	validation := c.Session.Native.Validation
	validation.Clock = c.Session.Native.Execution.Clock
	newAdministrator := func(authorized identity.UserID) *sessionpg.AuditRetentionPolicyAdministrator {
		t.Helper()
		keys := c.OTP.RequestKeys
		keys.Namespace = referenceAuditPolicyKeyNamespace
		keys.Policy.Authorization = referenceAuditRetentionAdministrationPolicy{actor: authorized, revision: authorization.Revision(keys.Policy.PolicyVersion)}
		owner, err := sessionpg.NewAuditRetentionPolicyAdministrator(f.pool, sessionpg.AuditRetentionPolicyAdministratorConfig{
			Source:      sessionpg.SessionServiceConfig{Repository: c.Session.Native.Execution.Repository, Profile: c.PasswordSignin.Native.Profile, Validation: validation},
			Coordinator: c.OTP.Coordinator, RequestKeys: keys, CSRF: c.PasswordSignin.Native.CSRFKey,
			PolicyID: "reference-audit-retention-administration", Reasons: []string{"retention_alignment", "reviewed"},
		})
		if err != nil {
			t.Fatal("construct native policy operator from the genuine Reference configuration", err)
		}
		return owner
	}
	owner := newAdministrator(actor.user)
	store, err := auditpg.NewRetentionPolicyStore(f.pool.Raw())
	if err != nil {
		t.Fatal(err)
	}
	const day = 24 * time.Hour
	defaults := auditpg.RetentionPolicyDefaults{Standard: 90 * day, Protected: 365 * day}
	bootstrap, err := store.Initialize(ctx, defaults)
	if err != nil || bootstrap.Version != 1 || bootstrap.Standard != defaults.Standard || bootstrap.Protected != defaults.Protected || bootstrap.InitializationAuditID == "" {
		t.Fatal("initialize durable Audit policy in the disposable migrated graph", err)
	}
	request := func(human organizationTestHuman, keyText string, proposal auditpg.RetentionPolicyUpdate) sessionpg.AuditRetentionPolicyUpdateRequest {
		t.Helper()
		token, err := session.ParseToken(human.cookies[0].Value)
		if err != nil {
			t.Fatal("parse genuine policy actor cookie")
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		csrf, err := session.ParseCSRFToken(human.csrf)
		if err != nil {
			t.Fatal("parse genuine policy actor synchronizer")
		}
		key, err := identity.NewIdempotencyKey([]byte(keyText))
		if err != nil {
			t.Fatal(err)
		}
		return sessionpg.AuditRetentionPolicyUpdateRequest{Source: session.GetRequest{TenantID: otpTenant, Credential: credential}, CSRF: csrf, Key: key, Proposal: proposal}
	}
	effects := func() [5]int {
		t.Helper()
		var found [5]int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.request_key_mappings WHERE namespace=$1),
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$2 AND purpose=$3),
 (SELECT count(*) FROM audit.retention_policy_revisions),
 (SELECT count(*) FROM audit.records WHERE tenant_id=$2 AND action='identity.audit_retention.change_policy' AND outcome=$4),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN identity.commands c USING(command_id) WHERE c.tenant_id=$2 AND c.purpose=$3)`, referenceAuditPolicyKeyNamespace, otpTenant, kernel.AuditRetentionPolicyUpdateRegistration().Operation.OperationID, int64(audit.OutcomeSucceeded)).Scan(&found[0], &found[1], &found[2], &found[3], &found[4]); err != nil {
			t.Fatal("read policy admission, revision, protected audit and lifecycle effects", err)
		}
		return found
	}
	active := func() auditpg.RetentionPolicy {
		t.Helper()
		found, err := store.Load(ctx)
		if err != nil {
			t.Fatal("read primary-clock active policy", err)
		}
		return found
	}
	assertLatest := func(proposal auditpg.RetentionPolicyUpdate) {
		t.Helper()
		latest, err := store.Latest(ctx)
		if err != nil || latest.Version != proposal.ExpectedVersion+1 || latest.Standard != proposal.Standard || latest.Protected != proposal.Protected || !latest.EffectiveBoundary.Equal(proposal.EffectiveBoundary) {
			t.Fatal("accepted policy lost exact durations, boundary or optimistic version", err)
		}
	}
	assertEffects := func(before [5]int, count int) {
		t.Helper()
		want := before
		for i := range want {
			want[i] += count
		}
		if effects() != want {
			t.Fatal("policy revision did not commit exactly one admission, command, revision, protected audit and lifecycle event")
		}
	}
	var now time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal("read native primary clock for the proposal boundary", err)
	}
	proposal := auditpg.RetentionPolicyUpdate{ExpectedVersion: 1, Standard: 120*day + time.Nanosecond, Protected: 400*day + time.Nanosecond, Reason: "retention_alignment", EffectiveBoundary: now.UTC().Add(-time.Second).Truncate(time.Microsecond)}
	first := request(actor, "reference-audit-policy-current", proposal)
	baseline := effects()
	wrongCSRF := first
	wrongCSRF.CSRF = request(other, "reference-audit-policy-wrong-csrf", proposal).CSRF
	for _, denial := range []struct {
		name  string
		owner *sessionpg.AuditRetentionPolicyAdministrator
		input sessionpg.AuditRetentionPolicyUpdateRequest
	}{
		{"wrong CSRF", owner, wrongCSRF},
		{"fresh unauthorized TOTP actor", owner, request(other, "reference-audit-policy-unauthorized", proposal)},
		{"authorized password-only actor", newAdministrator(passwordOnly.user), request(passwordOnly, "reference-audit-policy-password-only", proposal)},
	} {
		result, err := denial.owner.Update(ctx, denial.input)
		if err == nil || result.Outcome == identity.CommitOutcomeCommitted || active() != bootstrap || effects() != baseline {
			t.Fatal(denial.name, "admitted a policy revision or changed durable effects", err)
		}
	}
	assertReceipt := func(result identity.CommandResult, input auditpg.RetentionPolicyUpdate, retentionVersion uint64) {
		t.Helper()
		registration := kernel.AuditRetentionPolicyUpdateRegistration()
		binding := result.Binding
		if result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.Operation != registration.Operation ||
			result.Feature.BeforeVersion != input.ExpectedVersion || result.Feature.AfterVersion != input.ExpectedVersion+1 || binding.CommandID == "" ||
			binding.TenantID != otpTenant || binding.UserID != actor.user || binding.ActorID != identity.ActorID(actor.user) || binding.ActorKind != authorization.SubjectUser ||
			binding.RecordID != "deployment" || binding.OperationID != registration.Operation.OperationID || binding.SchemaID != registration.Operation.SchemaID ||
			binding.SchemaVersion != registration.Operation.SchemaVersion || binding.PolicyID != "reference-audit-retention-administration" || binding.PolicyVersion != c.OTP.RequestKeys.Policy.PolicyVersion || result.AuditEventID == "" {
			t.Fatal("policy receipt lost its genuine actor, deployment, schema, policy or sequential revision")
		}
		raw, err := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
		if err != nil {
			t.Fatal("invalid native policy command identity")
		}
		var protected, exactRevision int
		var payload []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id
  WHERE b.command_id=$1 AND b.tenant_id=$2 AND b.event_index=0 AND b.retention_policy_version=$3::numeric
  AND r.record_id=$4 AND r.tenant_id=$2 AND r.actor_id=$5 AND r.action='identity.audit_retention.change_policy'
  AND r.subject_type='audit_retention_policy' AND r.subject_id='deployment' AND r.outcome=$6
  AND convert_from(r.canonical_record,'UTF8')::jsonb #>> '{attributes,retention.class}'='protected'),
 (SELECT count(*) FROM audit.retention_policy_revisions WHERE command_id=$1 AND tenant_id=$2 AND version=$7::numeric
  AND standard_nanoseconds=$8 AND protected_nanoseconds=$9 AND effective_at=$10 AND reason=$11),
 (SELECT m.payload FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id
  WHERE b.command_id=$1 AND b.tenant_id=$2 AND b.event_index=0 AND m.topic='identity.audit_retention.policy_changed.v1')`, raw, otpTenant, strconv.FormatUint(retentionVersion, 10), result.AuditEventID, string(actor.user), int64(audit.OutcomeSucceeded), strconv.FormatUint(input.ExpectedVersion+1, 10), int64(input.Standard), int64(input.Protected), input.EffectiveBoundary, input.Reason).Scan(&protected, &exactRevision, &payload); err != nil || protected != 1 || exactRevision != 1 {
			t.Fatal("policy commit lacks its exact revision, original protected audit policy or lifecycle event", err)
		}
		var lifecycle struct {
			CommandID     string `json:"command_id"`
			TenantID      string `json:"tenant_id"`
			UserID        string `json:"user_id"`
			OperationID   string `json:"operation_id"`
			SubjectType   string `json:"subject_type"`
			SubjectID     string `json:"subject_id"`
			BeforeVersion string `json:"before_version"`
			AfterVersion  string `json:"after_version"`
		}
		if json.Unmarshal(payload, &lifecycle) != nil || lifecycle.CommandID != string(binding.CommandID) || lifecycle.TenantID != otpTenant || lifecycle.UserID != string(actor.user) ||
			lifecycle.OperationID != binding.OperationID || lifecycle.SubjectType != "audit_retention_policy" || lifecycle.SubjectID != "deployment" ||
			lifecycle.BeforeVersion != strconv.FormatUint(input.ExpectedVersion, 10) || lifecycle.AfterVersion != strconv.FormatUint(input.ExpectedVersion+1, 10) {
			t.Fatal("policy lifecycle lost the original command, actor or deployment revision")
		}
	}
	committed, err := owner.Update(ctx, first)
	if err != nil {
		t.Fatal("genuine fresh password/TOTP actor could not update deployment policy", err)
	}
	assertReceipt(committed, proposal, 1)
	assertLatest(proposal)
	assertEffects(baseline, 1)
	current := active()
	if current.Version != 2 || current.Standard != proposal.Standard || current.Protected != proposal.Protected || current.InitializedAt != bootstrap.InitializedAt || current.InitializationAuditID != bootstrap.InitializationAuditID {
		t.Fatal("current revision was not selected without replacing the original bootstrap")
	}
	assertChangedIntent := func(original sessionpg.AuditRetentionPolicyUpdateRequest, current auditpg.RetentionPolicy) {
		t.Helper()
		for _, change := range []struct {
			name   string
			mutate func(*auditpg.RetentionPolicyUpdate)
		}{
			{"expected version", func(p *auditpg.RetentionPolicyUpdate) { p.ExpectedVersion++ }},
			{"standard nanosecond", func(p *auditpg.RetentionPolicyUpdate) { p.Standard++ }},
			{"protected nanosecond", func(p *auditpg.RetentionPolicyUpdate) { p.Protected++ }},
			{"allowed reason", func(p *auditpg.RetentionPolicyUpdate) { p.Reason = "reviewed" }},
			{"effective microsecond", func(p *auditpg.RetentionPolicyUpdate) {
				p.EffectiveBoundary = p.EffectiveBoundary.Add(time.Microsecond)
			}},
		} {
			changed := original
			change.mutate(&changed.Proposal)
			before := effects()
			result, err := owner.Update(ctx, changed)
			var conflict identity.ConflictError
			if !errors.As(err, &conflict) || result.Outcome == identity.CommitOutcomeCommitted || active() != current || effects() != before {
				t.Fatal("same key accepted changed", change.name, "or changed durable effects", err)
			}
		}
	}
	assertChangedIntent(first, current)
	next := proposal
	next.ExpectedVersion, next.Standard, next.Reason = 2, 180*day+3*time.Nanosecond, "reviewed"
	second, err := owner.Update(ctx, request(actor, "reference-audit-policy-next-current", next))
	if err != nil {
		t.Fatal("accept a newer active policy revision", err)
	}
	assertReceipt(second, next, 2)
	assertLatest(next)
	assertEffects(baseline, 2)
	current = active()
	if current.Version != 3 || current.Standard != next.Standard || current.Protected != next.Protected {
		t.Fatal("newer committed revision did not become the primary-clock active policy")
	}
	beforeReplay := effects()
	recovered, err := owner.Update(ctx, first)
	if err != nil || !reflect.DeepEqual(recovered, committed) || effects() != beforeReplay || active() != current {
		t.Fatal("same original key rebuilt its command or audit plan from the newer active policy", err)
	}
	assertReceipt(recovered, proposal, 1)
	future := next
	future.ExpectedVersion, future.Protected, future.Reason = 3, 500*day+7*time.Nanosecond, "retention_alignment"
	future.EffectiveBoundary = now.UTC().Add(24 * time.Hour).Truncate(time.Microsecond)
	futureRequest := request(actor, "reference-audit-policy-future", future)
	scheduled, err := owner.Update(ctx, futureRequest)
	if err != nil {
		t.Fatal("accept an exact future-effective policy without activating it early", err)
	}
	assertReceipt(scheduled, future, 3)
	assertLatest(future)
	assertEffects(baseline, 3)
	if active() != current {
		t.Fatal("future accepted policy became active before its exact primary-clock boundary")
	}
	assertChangedIntent(futureRequest, current)
	beforeReplay = effects()
	recovered, err = owner.Update(ctx, futureRequest)
	if err != nil || !reflect.DeepEqual(recovered, scheduled) || effects() != beforeReplay || active() != current {
		t.Fatal("exact future-policy retry changed its receipt, effects or current eligibility", err)
	}
	publicKey, err := identity.NewIdempotencyKey([]byte("reference-audit-policy-selected-operator"))
	if err != nil {
		t.Fatal(err)
	}
	publicRequest := reference.AuditRetentionPolicyUpdateRequest{TenantID: otpTenant,
		Bearer: authentication.NewBearerCredential(actor.cookies[0].Value), CSRF: first.CSRF,
		IdempotencyKey: publicKey, ExpectedPolicyVersion: 4, StandardDuration: 200*day + time.Nanosecond,
		ProtectedDuration: future.Protected, Reason: "reviewed", EffectiveBoundary: future.EffectiveBoundary.Add(time.Microsecond)}
	public, err := features.AuditRetentionPolicyUpdate(ctx, publicRequest)
	if err != nil || public.PolicyVersion != 5 || public.AuditID == "" {
		t.Fatal("selected Reference operator did not return the exact committed public receipt", err)
	}
	assertEffects(baseline, 4)
	badCSRF := publicRequest
	badCSRF.CSRF = session.CSRFToken{}
	if result, err := features.AuditRetentionPolicyUpdate(ctx, badCSRF); err == nil || result != (reference.AuditRetentionPolicyUpdateResult{}) {
		t.Fatal("public Reference operator disclosed the result without the original CSRF", err)
	}
	if result, err := features.AuditRetentionPolicyUpdate(ctx, publicRequest); err != nil || result != public || active() != current {
		t.Fatal("public Reference replay altered its original receipt or activated a future revision", err)
	}
	assertEffects(baseline, 4)
	var bootstrapRows, bootstrapAudits int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM audit.retention_policy WHERE singleton AND version=1 AND standard_nanoseconds=$1 AND protected_nanoseconds=$2 AND initialized_at=$3 AND initialization_audit_id=$4),
 (SELECT count(*) FROM audit.records WHERE record_id=$4 AND actor_id='audit-retention-bootstrap' AND action='identity.audit_retention.change_policy'
  AND subject_type='audit_retention_policy' AND subject_id='deployment' AND outcome=$5
  AND convert_from(canonical_record,'UTF8')::jsonb #>> '{attributes,retention.class}'='protected')`, int64(defaults.Standard), int64(defaults.Protected), bootstrap.InitializedAt, bootstrap.InitializationAuditID, int64(audit.OutcomeSucceeded)).Scan(&bootstrapRows, &bootstrapAudits); err != nil || bootstrapRows != 1 || bootstrapAudits != 1 {
		t.Fatal("online policy administration changed the durable bootstrap or lost its protected initialization audit", err)
	}
}
