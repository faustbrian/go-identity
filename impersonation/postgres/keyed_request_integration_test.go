//go:build integration

package impersonationpostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

func TestImpersonationKeyedRequestOriginalPendingReceiptAndRestartPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	_, cfg, requester, approver := newM24ServiceFixture(t, ctx, pool)
	for _, migration := range m24Must((SelfStopMigrationSource{}).Load(ctx))[1:] {
		m24Exec(t, ctx, pool, migration.UpSQL())
	}
	keyHistory := m24Must((kernel.RequestKeyPreparationMigrationSource{
		Base: kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 40}, Version: 41,
	}).Load(ctx))
	for _, migration := range keyHistory {
		if migration.Version() >= 40 {
			m24Exec(t, ctx, pool, migration.UpSQL())
		}
	}
	policy := &m24KeyedRequestAuthorization{legacy: cfg.Authorization.(*m24Authorization)}
	cfg.Authorization = policy
	native := m24Must(NewService(pool, cfg))
	keys := m24Must(kernel.NewRequestKeyConfig("m24-keyed-request", [32]byte{93}, kernel.CommandQueryPolicy{
		Authorization: policy, Clock: cfg.Session.Validation.Clock, PolicyVersion: cfg.Policy.Version(),
	}))
	custody := KeyedRequestCustody{
		ConfigurationID: "m24-keyed-request-v1", ActiveKey: "m24-request-v1",
		Keys: map[string][]byte{"m24-request-v1": bytes.Repeat([]byte{94}, 32)},
	}
	service := m24Must(NewKeyedRequestService(native, keys, custody))
	const rawKey = "m24-original-pending-grant-request"
	input := KeyedRequestInput{
		Authentication: requester, Target: "target-user",
		Scope:    m24Must(impersonation.NewScope([]string{"profile.read", "address.read"})),
		Reason:   m24Must(impersonation.NewReason("private support case request")),
		Duration: 10 * time.Minute, RequiredApprovals: 1, Network: "192.0.2.11",
		Key: m24Must(identity.NewIdempotencyKey([]byte(rawKey))),
	}
	before := snapshotM24KeyedRequestEffects(t, ctx, pool)
	for _, invalid := range []string{"actor", "csrf", "tenant", "request-policy", "admission-policy", "zero-approvals", "different-approvals"} {
		wrong := input
		wantErr := error(identity.ForbiddenError{})
		switch invalid {
		case "actor":
			wrong.Authentication = approver
		case "csrf":
			wrong.Authentication.CSRF = approver.CSRF
		case "tenant":
			wrong.Authentication.Tenant = "foreign-tenant"
		case "request-policy":
			policy.denyRequest = true
		case "admission-policy":
			policy.denyAdmission = true
		case "zero-approvals":
			wrong.RequiredApprovals = 0
			wantErr = impersonation.ErrInvalidInput
		case "different-approvals":
			wrong.RequiredApprovals = 2
			wantErr = impersonation.ErrInvalidInput
		}
		denied, err := service.Request(ctx, wrong)
		policy.denyRequest, policy.denyAdmission = false, false
		if !errors.Is(err, wantErr) || !reflect.DeepEqual(denied, identity.CommandResult{}) {
			t.Fatal("keyed Request accepted invalid authority or configured approval count, or disclosed correlation", invalid, err)
		}
		if after := snapshotM24KeyedRequestEffects(t, ctx, pool); !reflect.DeepEqual(after, before) {
			t.Fatal("rejected keyed Request changed native or request-mapping state", invalid)
		}
	}

	policy.admissionChecks, policy.requestChecks = 0, 0
	pending := m24Must(service.Request(ctx, input))
	binding := pending.Binding
	if pending.Outcome != identity.CommitOutcomeCommitted || binding.CommandID == "" ||
		binding.RecordID != string(binding.CommandID) || binding.CorrelationID != string(binding.CommandID) ||
		binding.TenantID != requester.Tenant || binding.ActorID != "request-admin" || binding.ActorKind != authorization.SubjectUser ||
		binding.UserID != input.Target || binding.OperationID != requestAction ||
		binding.PolicyID != cfg.Policy.ID() || binding.PolicyVersion != cfg.Policy.Version() ||
		pending.Feature == nil || pending.Feature.BeforeVersion != 0 || pending.Feature.AfterVersion != 1 {
		t.Fatal("keyed Request did not return the original pending grant's exact 0-to-1 receipt")
	}
	if policy.admissionChecks == 0 || policy.requestChecks == 0 {
		t.Fatal("keyed Request omitted current request admission or native grant-request authorization")
	}
	assertM24Grant(t, ctx, pool, binding.CommandID, "pending_approval", 1, 0)
	assertM24CommandEffects(t, ctx, pool, binding.CommandID, 1)
	assertM24NoSessionIssuance(t, ctx, pool)
	if effects := m24KeyedStartEffects(t, ctx, pool); effects != [6]int{0, 0, 1, 1, 1, 4} {
		t.Fatal("grant request activated authority or split its single audit, lifecycle and charged attempt", effects)
	}
	policy.legacy.recovery[string(binding.CommandID)] = binding
	committed := snapshotM24KeyedRequestEffects(t, ctx, pool)
	restartedNative := m24Must(NewService(pool, cfg))
	restarted := m24Must(NewKeyedRequestService(restartedNative, keys, custody))
	for _, wrapper := range []*KeyedRequestService{service, restarted} {
		replayed := m24Must(wrapper.Request(ctx, input))
		if !reflect.DeepEqual(replayed, pending) {
			t.Fatal("same-key replay or reconstructed wrapper changed the exact original pending receipt")
		}
	}

	for _, variation := range []string{"target", "scope", "reason", "duration"} {
		changed := input
		switch variation {
		case "target":
			changed.Target = "approve-admin"
		case "scope":
			changed.Scope = m24Must(impersonation.NewScope([]string{"profile.read"}))
		case "reason":
			changed.Reason = m24Must(impersonation.NewReason("another private support case request"))
		case "duration":
			changed.Duration = 11 * time.Minute
		}
		conflicted, err := restarted.Request(ctx, changed)
		var conflict identity.ConflictError
		if !errors.As(err, &conflict) || !reflect.DeepEqual(conflicted, identity.CommandResult{}) {
			t.Fatal("changed keyed Request intent did not conflict without original correlation", variation, err)
		}
	}
	for _, invalid := range []string{"csrf", "admission-policy", "recovery-policy"} {
		wrong := input
		switch invalid {
		case "csrf":
			wrong.Authentication.CSRF = approver.CSRF
		case "admission-policy":
			policy.denyAdmission = true
		case "recovery-policy":
			policy.denyRecovery = true
		}
		denied, err := restarted.Request(ctx, wrong)
		policy.denyAdmission, policy.denyRecovery = false, false
		if !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(denied, identity.CommandResult{}) {
			t.Fatal("retained request key bypassed current CSRF, admission or recovery policy", invalid, err)
		}
	}
	if after := snapshotM24KeyedRequestEffects(t, ctx, pool); !reflect.DeepEqual(after, committed) {
		t.Fatal("replay, changed intent or denied recovery changed the original grant, counters or native effects")
	}
	var mappings, leaks int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.request_key_mappings),
		(SELECT count(*) FROM audit.records WHERE position(convert_to($1,'UTF8') in canonical_record)>0)`, rawKey).Scan(&mappings, &leaks); err != nil || mappings != 1 || leaks != 0 {
		t.Fatal("keyed Request duplicated request correlation or disclosed its raw key in audit", mappings, leaks, err)
	}
	metadata := m24Must(json.Marshal(pending))
	for _, secret := range []string{rawKey, "private support case request", requester.Bearer.Token(), approver.Bearer.Token()} {
		if bytes.Contains(metadata, []byte(secret)) {
			t.Fatal("grant-request receipt disclosed a request key, private reason or administrator credential")
		}
	}
	assertM24Grant(t, ctx, pool, binding.CommandID, "pending_approval", 1, 0)
	assertM24CommandEffects(t, ctx, pool, binding.CommandID, 1)
	assertM24NoSessionIssuance(t, ctx, pool)

	gateCalls := 0
	gate := func(_ context.Context, actor identity.UserID) error {
		gateCalls++
		if actor != "request-admin" {
			t.Fatal("request-admission gate received a different authenticated actor")
		}
		return nil
	}
	if rejected, err := restarted.RequestWithAdmission(ctx, input, nil); err == nil || !reflect.DeepEqual(rejected, identity.CommandResult{}) {
		t.Fatal("missing request-admission gate did not fail closed")
	}
	if replayed := m24Must(restarted.RequestWithAdmission(ctx, input, gate)); !reflect.DeepEqual(replayed, pending) || gateCalls != 1 {
		t.Fatal("authorized replay omitted or repeated the exact-actor gate, or changed the original receipt")
	}
	wrongCSRF := input
	wrongCSRF.Authentication.CSRF = approver.CSRF
	if rejected, err := restarted.RequestWithAdmission(ctx, wrongCSRF, gate); !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(rejected, identity.CommandResult{}) || gateCalls != 1 {
		t.Fatal("wrong CSRF reached the request-admission gate or disclosed the original result")
	}
	policy.denyRequest = true
	rejected, err := restarted.RequestWithAdmission(ctx, input, gate)
	policy.denyRequest = false
	if !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(rejected, identity.CommandResult{}) || gateCalls != 1 {
		t.Fatal("request-admission gate ran before current target and scope authorization")
	}
	limited := input
	limited.Key = m24Must(identity.NewIdempotencyKey([]byte("m24-rate-denied-grant-request")))
	rateDenied := errors.New("request admission denied")
	denyGate := func(_ context.Context, actor identity.UserID) error {
		gateCalls++
		if actor != "request-admin" {
			t.Fatal("denied request-admission gate received a different authenticated actor")
		}
		return rateDenied
	}
	if rejected, err := restarted.RequestWithAdmission(ctx, limited, denyGate); !errors.Is(err, rateDenied) || !reflect.DeepEqual(rejected, identity.CommandResult{}) || gateCalls != 2 {
		t.Fatal("rate-denied fresh key executed or disclosed a request result", err)
	}
	if after := snapshotM24KeyedRequestEffects(t, ctx, pool); !reflect.DeepEqual(after, committed) {
		t.Fatal("request-admission gate failures or replay changed a mapping, grant, counters or native effects")
	}

	rotatedCustody := KeyedRequestCustody{
		ConfigurationID: custody.ConfigurationID, ActiveKey: "m24-request-v2",
		Keys: map[string][]byte{
			"m24-request-v1": bytes.Repeat([]byte{94}, 32),
			"m24-request-v2": bytes.Repeat([]byte{95}, 32),
		},
	}
	rotated := m24Must(NewKeyedRequestService(restartedNative, keys, rotatedCustody))
	if replayed := m24Must(rotated.Request(ctx, input)); !reflect.DeepEqual(replayed, pending) {
		t.Fatal("custody rotation with the original key retained changed the original pending receipt")
	}
	missingHistoricalKey := KeyedRequestCustody{
		ConfigurationID: custody.ConfigurationID, ActiveKey: "m24-request-v2",
		Keys: map[string][]byte{"m24-request-v2": bytes.Repeat([]byte{95}, 32)},
	}
	withoutOriginalKey := m24Must(NewKeyedRequestService(restartedNative, keys, missingHistoricalKey))
	denied, err := withoutOriginalKey.Request(ctx, input)
	if !errors.Is(err, identity.UnavailableError{}) || !reflect.DeepEqual(denied, identity.CommandResult{}) {
		t.Fatal("missing historical custody key disclosed metadata or replaced the original request", err)
	}
	if after := snapshotM24KeyedRequestEffects(t, ctx, pool); !reflect.DeepEqual(after, committed) {
		t.Fatal("custody rotation or a missing historical key changed the original mapping or native effects")
	}

	// Retain the acknowledged mapping, but lose its winner before execution.
	// A reconstructed wrapper must observe uncertainty, not take over mutation.
	lost := input
	lost.Key = m24Must(identity.NewIdempotencyKey([]byte("m24-request-without-execution")))
	scope := kernel.RequestKeyScope{
		TenantID: requester.Tenant, ActorID: binding.ActorID, ActorKind: authorization.SubjectUser,
		Method: "POST", RouteID: requestAction,
	}
	intent := m24Must(keyedRequestIntent(service.configurationID, cfg.Policy, lost))
	invocation := &keyedRequestInvocation{service: service, scope: scope, intent: intent, input: lost}
	phase := &approvalPhase{service: native, keyedRequest: invocation}
	coordinator := m24Must(service.coordinator(phase))
	caller := service.caller(scope, "identity.request-admission", requestAction, string(lost.Target))
	admitted, wire, err := coordinator.ResolvePreparedRequestKey(ctx, scope, lost.Key, intent, caller, keyedRequestRegistration(), phase)
	if err != nil {
		t.Fatal("could not retain the original grant-request preparation", err)
	}
	original := m24Must(phase.RestoreRequestKey(ctx, admitted, wire))
	clear(wire)
	policy.legacy.recovery[string(original.CommandID)] = original
	preparedOnly := snapshotM24KeyedRequestEffects(t, ctx, pool)
	unknown, err := restarted.Request(ctx, lost)
	var ambiguous identity.UnknownCommitError
	if !errors.As(err, &ambiguous) || ambiguous.CommandID != original.CommandID ||
		unknown.Outcome != identity.CommitOutcomeUnknown || unknown.Binding != original || unknown.Validate() != nil {
		t.Fatal("mapping without execution became a fresh grant or a fabricated rollback", unknown.Outcome, err)
	}
	if after := snapshotM24KeyedRequestEffects(t, ctx, pool); !reflect.DeepEqual(after, preparedOnly) {
		t.Fatal("status-only retry took over the lost request or changed its mapping, counters or native effects")
	}
	assertM24Grant(t, ctx, pool, binding.CommandID, "pending_approval", 1, 0)
	assertM24CommandEffects(t, ctx, pool, original.CommandID, 0)
	assertM24NoSessionIssuance(t, ctx, pool)
}

type m24KeyedRequestAuthorization struct {
	legacy          *m24Authorization
	denyAdmission   bool
	denyRequest     bool
	denyRecovery    bool
	admissionChecks int
	requestChecks   int
}

func (p *m24KeyedRequestAuthorization) Decide(ctx context.Context, caller authorization.DecisionContext) (authorization.Decision, error) {
	denied := authorization.Decision{Outcome: authorization.Deny, Revision: p.legacy.revision}
	if err := ctx.Err(); err != nil {
		return denied, err
	}
	r := caller.Request
	if r.Resource.Type == "identity.request-admission" {
		admission, _ := r.Resource.Attributes["identity.request.admission"].Bool()
		method, _ := r.Resource.Attributes["identity.request.method"].String()
		namespace, _ := r.Resource.Attributes["identity.request.namespace"].String()
		if !p.denyAdmission && caller.PolicyRevision == p.legacy.revision && r.Tenant == "m24-tenant" &&
			r.Subject.Kind == authorization.SubjectUser && r.Subject.ID == "request-admin" &&
			r.Action == requestAction && r.Resource.ID == requestAction && admission && method == "POST" && namespace == "m24-keyed-request" {
			p.admissionChecks++
			return authorization.Decision{Outcome: authorization.Allow, Revision: p.legacy.revision}, nil
		}
		return denied, nil
	}
	if r.Action == requestAction {
		recovering, _ := r.Resource.Attributes["identity.command.recovery"].Bool()
		if p.denyRequest || recovering && p.denyRecovery {
			return denied, nil
		}
		if !recovering {
			p.requestChecks++
		}
	}
	return p.legacy.Decide(ctx, caller)
}

func snapshotM24KeyedRequestEffects(t *testing.T, ctx context.Context, pool *database.Pool) []string {
	t.Helper()
	tables := []string{
		"identity_impersonation.grants", "identity_impersonation.approvals", "identity_impersonation.active_grants", "identity_impersonation.stop_proofs",
		"session_store.sessions", "session_store.families", "session_store.session_issuances",
		"identity.identity_command_id_claims", "identity.commands", "identity.request_key_mappings",
		"audit.identity_command_bindings", "audit.records", "public.identity_outbox_bindings", "public.outbox_messages",
		"m24_risk.counter_windows", "m24_risk.counter_aliases", "m24_risk.counter_charges", "m24_risk.counter_snapshots",
	}
	state := make([]string, len(tables))
	for i, table := range tables {
		query := `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]'::jsonb)::text FROM ` + table + ` r`
		if err := pool.Raw().QueryRow(ctx, query).Scan(&state[i]); err != nil {
			t.Fatal("read keyed Request fixture state", table, err)
		}
	}
	return state
}
