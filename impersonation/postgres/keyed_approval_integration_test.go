//go:build integration

package impersonationpostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestImpersonationKeyedApprovalOriginalReceiptAndRestartPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	native, cfg, requester, reviewer := newM24ServiceFixture(t, ctx, pool)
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
	requestID := m24Must(identity.NewCommandID())
	grantID := impersonation.GrantID(requestID)
	request := m24Must(native.PrepareRequest(ctx, RequestInput{
		Authentication: requester, CommandID: requestID, Target: "target-user",
		Scope:    m24Must(impersonation.NewScope([]string{"profile.read", "address.read"})),
		Reason:   m24Must(impersonation.NewReason("private support case request")),
		Duration: 10 * time.Minute, Network: "192.0.2.11",
	}))
	if result := m24Must(native.Execute(ctx, request)); result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("original grant request did not commit")
	}
	policy := &m24KeyedApprovalAuthorization{legacy: cfg.Authorization.(*m24Authorization), grantID: grantID}
	cfg.Authorization = policy
	native = m24Must(NewService(pool, cfg))
	keys := m24Must(kernel.NewRequestKeyConfig("m24-keyed-approval", [32]byte{96}, kernel.CommandQueryPolicy{
		Authorization: policy, Clock: cfg.Session.Validation.Clock, PolicyVersion: cfg.Policy.Version(),
	}))
	custody := KeyedApprovalCustody{
		ConfigurationID: "m24-keyed-approval-v1", ActiveKey: "m24-approval-v1",
		Keys: map[string][]byte{"m24-approval-v1": bytes.Repeat([]byte{97}, 32)},
	}
	service := m24Must(NewKeyedApprovalService(native, keys, custody))
	if service.RequiredApprovals() != 1 || (*KeyedApprovalService)(nil).RequiredApprovals() != 0 {
		t.Fatal("approval service did not expose only its actual selected quorum")
	}
	const rawKey = "m24-original-distinct-grant-approval"
	input := KeyedApprovalInput{
		Authentication: reviewer, GrantID: grantID, ExpectedVersion: 1,
		Reason:  m24Must(impersonation.NewReason("private distinct administrator approval")),
		Network: "192.0.2.12", Key: m24Must(identity.NewIdempotencyKey([]byte(rawKey))),
	}
	before := snapshotM24KeyedRequestEffects(t, ctx, pool)
	for _, invalid := range []string{"self", "csrf", "tenant", "unknown-grant", "malformed-grant", "approval-policy", "admission-policy"} {
		wrong := input
		switch invalid {
		case "self":
			wrong.Authentication = requester
		case "csrf":
			wrong.Authentication.CSRF = requester.CSRF
		case "tenant":
			wrong.Authentication.Tenant = "foreign-tenant"
		case "unknown-grant":
			wrong.GrantID = impersonation.GrantID(m24Must(identity.NewCommandID()))
		case "malformed-grant":
			wrong.GrantID = "not-a-grant"
		case "approval-policy":
			policy.denyApproval = true
		case "admission-policy":
			policy.denyAdmission = true
		}
		denied, err := service.Approve(ctx, wrong)
		policy.denyApproval, policy.denyAdmission = false, false
		if err == nil || !reflect.DeepEqual(denied, identity.CommandResult{}) {
			t.Fatal("keyed approval accepted invalid authority or named grant, or disclosed correlation", invalid)
		}
		if after := snapshotM24KeyedRequestEffects(t, ctx, pool); !reflect.DeepEqual(after, before) {
			t.Fatal("rejected keyed approval changed mapping, original grant or native effects", invalid)
		}
	}

	gateCalls := 0
	gate := func(bounded context.Context, actor identity.UserID) error {
		gateCalls++
		if _, ok := bounded.Deadline(); !ok || actor != "approve-admin" || policy.approvalChecks == 0 {
			t.Fatal("approval gate ran without bounded context, authenticated reviewer or prior named-grant and scope authorization")
		}
		return nil
	}
	if denied, err := service.ApproveWithAdmission(ctx, input, nil); err == nil || !reflect.DeepEqual(denied, identity.CommandResult{}) {
		t.Fatal("missing approval admission gate did not fail closed")
	}
	wrongCSRF := input
	wrongCSRF.Authentication.CSRF = requester.CSRF
	if denied, err := service.ApproveWithAdmission(ctx, wrongCSRF, gate); err == nil || !reflect.DeepEqual(denied, identity.CommandResult{}) || gateCalls != 0 {
		t.Fatal("invalid CSRF reached approval admission or disclosed a result")
	}
	policy.denyApproval = true
	denied, err := service.ApproveWithAdmission(ctx, input, gate)
	policy.denyApproval = false
	if !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(denied, identity.CommandResult{}) || gateCalls != 0 {
		t.Fatal("approval gate ran before current named-grant and original-scope authority")
	}
	limited := input
	limited.Key = m24Must(identity.NewIdempotencyKey([]byte("m24-rate-denied-grant-approval")))
	rateDenied := errors.New("approval admission denied")
	if denied, err := service.ApproveWithAdmission(ctx, limited, func(bounded context.Context, actor identity.UserID) error {
		_ = gate(bounded, actor)
		return rateDenied
	}); !errors.Is(err, rateDenied) || !reflect.DeepEqual(denied, identity.CommandResult{}) || gateCalls != 1 {
		t.Fatal("rate-denied fresh approval key changed or disclosed a result", err)
	}
	if after := snapshotM24KeyedRequestEffects(t, ctx, pool); !reflect.DeepEqual(after, before) {
		t.Fatal("approval admission rejection retained a mapping, approval or charged attempt")
	}

	policy.admissionChecks, policy.approvalChecks = 0, 0
	approved := m24Must(service.Approve(ctx, input))
	binding := approved.Binding
	if approved.Outcome != identity.CommitOutcomeCommitted || binding.CommandID == "" || string(binding.CommandID) == string(grantID) ||
		binding.RecordID != string(grantID) || binding.CorrelationID != string(binding.CommandID) ||
		binding.TenantID != reviewer.Tenant || binding.ActorID != "approve-admin" || binding.ActorKind != authorization.SubjectUser ||
		binding.UserID != "target-user" || binding.OperationID != approveAction ||
		binding.PolicyID != cfg.Policy.ID() || binding.PolicyVersion != cfg.Policy.Version() ||
		approved.Feature == nil || approved.Feature.BeforeVersion != 1 || approved.Feature.AfterVersion != 2 {
		t.Fatal("keyed approval did not return the exact distinct reviewer's original 1-to-2 receipt")
	}
	if policy.admissionChecks == 0 || policy.approvalChecks == 0 {
		t.Fatal("keyed approval omitted request admission or exact grant and retained-scope authorization")
	}
	policy.legacy.recovery[string(binding.CommandID)] = binding
	assertM24Grant(t, ctx, pool, requestID, "approved", 2, 1)
	assertM24CommandEffects(t, ctx, pool, binding.CommandID, 1)
	assertM24NoSessionIssuance(t, ctx, pool)
	if effects := m24KeyedStartEffects(t, ctx, pool); effects != [6]int{0, 0, 2, 2, 2, 8} {
		t.Fatal("approval activated authority or split its single audit, lifecycle and charged attempt", effects)
	}
	committed := snapshotM24KeyedRequestEffects(t, ctx, pool)
	restarted := m24Must(NewKeyedApprovalService(m24Must(NewService(pool, cfg)), keys, custody))
	projected, projectedReceipt, err := restarted.ApproveQuorum(ctx, input)
	q := projected.Quorum
	if err != nil || !reflect.DeepEqual(projectedReceipt, approved) || q.GrantID != grantID || q.RequiredApprovals != 1 ||
		q.Version != 2 || q.Status != impersonation.StatusApproved || len(q.Approvals) != 1 || q.Approvals[0].ApproverID != "approve-admin" || q.Approvals[0].DecidedAt.IsZero() {
		t.Fatal("fixed-one replay did not return its exact original approved quorum", err)
	}
	for _, wrapper := range []*KeyedApprovalService{service, restarted} {
		if replayed := m24Must(wrapper.Approve(ctx, input)); !reflect.DeepEqual(replayed, approved) {
			t.Fatal("same-key replay after advancement or restart lost the original approval receipt")
		}
	}
	gateCalls = 0
	if replayed := m24Must(restarted.ApproveWithAdmission(ctx, input, gate)); !reflect.DeepEqual(replayed, approved) || gateCalls != 1 {
		t.Fatal("already-advanced approval replay omitted its exact-reviewer gate or changed its receipt")
	}
	changed := input
	changed.Reason = m24Must(impersonation.NewReason("another private approval reason"))
	conflicted, err := restarted.Approve(ctx, changed)
	var conflict identity.ConflictError
	if !errors.As(err, &conflict) || conflict.CommandID != "" || !reflect.DeepEqual(conflicted, identity.CommandResult{}) {
		t.Fatal("same approval key with a changed reason did not conflict without original correlation")
	}
	stale := input
	stale.Key = m24Must(identity.NewIdempotencyKey([]byte("m24-stale-new-approval-key")))
	conflicted, err = restarted.Approve(ctx, stale)
	if (!errors.Is(err, impersonation.ErrConflict) && !errors.As(err, &conflict)) || !reflect.DeepEqual(conflicted, identity.CommandResult{}) {
		t.Fatal("a new key approved an already advanced grant or disclosed an original result", err)
	}
	for _, invalid := range []string{"csrf", "approval-policy", "admission-policy", "recovery-policy"} {
		wrong := input
		switch invalid {
		case "csrf":
			wrong.Authentication.CSRF = requester.CSRF
		case "approval-policy":
			policy.denyApproval = true
		case "admission-policy":
			policy.denyAdmission = true
		case "recovery-policy":
			policy.denyRecovery = true
		}
		denied, err := restarted.Approve(ctx, wrong)
		policy.denyApproval, policy.denyAdmission, policy.denyRecovery = false, false, false
		if !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(denied, identity.CommandResult{}) {
			t.Fatal("retained approval key bypassed current authentication, exact approval or recovery policy", invalid)
		}
	}
	if after := snapshotM24KeyedRequestEffects(t, ctx, pool); !reflect.DeepEqual(after, committed) {
		t.Fatal("approval replay, conflict or denied recovery changed grant, mapping, counters or native effects")
	}
	var mappings, leaks int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.request_key_mappings),
		(SELECT count(*) FROM audit.records WHERE position(convert_to($1,'UTF8') in canonical_record)>0)`, rawKey).Scan(&mappings, &leaks); err != nil || mappings != 1 || leaks != 0 {
		t.Fatal("keyed approval duplicated its mapping or disclosed its raw request key in audit", mappings, leaks, err)
	}
	metadata := m24Must(json.Marshal(approved))
	for _, secret := range []string{rawKey, input.Reason.StorageText(), "private support case request", reviewer.Bearer.Token(), requester.Bearer.Token()} {
		if bytes.Contains(metadata, []byte(secret)) {
			t.Fatal("approval receipt disclosed a private reason, key or administrator credential")
		}
	}
	assertM24Grant(t, ctx, pool, requestID, "approved", 2, 1)
	assertM24CommandEffects(t, ctx, pool, binding.CommandID, 1)
	assertM24NoSessionIssuance(t, ctx, pool)
}

func TestImpersonationKeyedApprovalPartialReceiptAfterLaterReviewerPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	_, _, cfg, writes, requester, firstReviewer, activation := newM24DenialFixture(t, ctx, pool)
	for _, migration := range m24Must((ConfigurableQuorumMigrationSource{}).Load(ctx))[9:] {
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
	m24Exec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('m24-tenant','approve-admin-2','active',1)`)
	secondReviewer := seedM24PasswordTOTPSession(t, ctx, pool, "approve-admin-2", cfg.Session.Validation.LookupKeys[0], cfg.CSRFKey)
	cfg.Policy = m24Must(impersonation.NewPolicyWithQuorum("m24-distinct-admin", 1, 2))
	requestID := m24Must(identity.NewCommandID())
	grantID := impersonation.GrantID(requestID)
	policy := &m24KeyedApprovalAuthorization{legacy: writes.base.activation.legacy, grantID: grantID}
	cfg.Authorization = policy
	native := m24Must(NewServiceWithConfigurableQuorum(pool, cfg, activation))
	request := m24Must(native.PrepareRequest(ctx, RequestInput{
		Authentication: requester, CommandID: requestID, Target: "target-user",
		Scope:    m24Must(impersonation.NewScope([]string{"profile.read", "address.read"})),
		Reason:   m24Must(impersonation.NewReason("private support case request")),
		Duration: 10 * time.Minute, Network: "192.0.2.11",
	}))
	if result := m24Must(native.Execute(ctx, request)); result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("two-reviewer grant request did not commit")
	}
	keys := m24Must(kernel.NewRequestKeyConfig("m24-keyed-approval", [32]byte{96}, kernel.CommandQueryPolicy{
		Authorization: policy, Clock: cfg.Session.Validation.Clock, PolicyVersion: cfg.Policy.Version(),
	}))
	custody := KeyedApprovalCustody{
		ConfigurationID: "m24-keyed-two-approval-v1", ActiveKey: "m24-approval-v1",
		Keys: map[string][]byte{"m24-approval-v1": bytes.Repeat([]byte{97}, 32)},
	}
	service := m24Must(NewKeyedApprovalService(native, keys, custody))
	if service.RequiredApprovals() != 2 {
		t.Fatal("approval service did not expose its selected two-reviewer quorum")
	}
	firstInput := KeyedApprovalInput{
		Authentication: firstReviewer, GrantID: grantID, ExpectedVersion: 1,
		Reason: m24Must(impersonation.NewReason("private first distinct approval")), Network: "192.0.2.12",
		Key: m24Must(identity.NewIdempotencyKey([]byte("m24-first-partial-approval"))),
	}
	first := m24Must(service.Approve(ctx, firstInput))
	if first.Outcome != identity.CommitOutcomeCommitted || first.Binding.ActorID != "approve-admin" || first.Binding.RecordID != string(grantID) ||
		first.Feature == nil || first.Feature.BeforeVersion != 1 || first.Feature.AfterVersion != 2 {
		t.Fatal("first keyed reviewer did not retain the original partial-quorum 1-to-2 receipt")
	}
	policy.legacy.recovery[string(first.Binding.CommandID)] = first.Binding
	assertM24Grant(t, ctx, pool, requestID, "pending_approval", 2, 1)
	secondInput := KeyedApprovalInput{
		Authentication: secondReviewer, GrantID: grantID, ExpectedVersion: 2,
		Reason: m24Must(impersonation.NewReason("private second distinct approval")), Network: "192.0.2.13",
		Key: m24Must(identity.NewIdempotencyKey([]byte("m24-second-final-approval"))),
	}
	second := m24Must(service.Approve(ctx, secondInput))
	if second.Outcome != identity.CommitOutcomeCommitted || second.Binding.ActorID != "approve-admin-2" || second.Binding.RecordID != string(grantID) ||
		second.Binding.CommandID == first.Binding.CommandID || second.Feature == nil || second.Feature.BeforeVersion != 2 || second.Feature.AfterVersion != 3 {
		t.Fatal("second keyed reviewer did not complete exactly the separate 2-to-3 decision")
	}
	assertM24Grant(t, ctx, pool, requestID, "approved", 3, 2)
	assertM24CommandEffects(t, ctx, pool, first.Binding.CommandID, 1)
	assertM24CommandEffects(t, ctx, pool, second.Binding.CommandID, 1)
	committed := snapshotM24KeyedRequestEffects(t, ctx, pool)
	restartedNative := m24Must(NewServiceWithConfigurableQuorum(pool, cfg, activation))
	restarted := m24Must(NewKeyedApprovalService(restartedNative, keys, custody))
	for _, wrapper := range []*KeyedApprovalService{service, restarted} {
		if replayed := m24Must(wrapper.Approve(ctx, firstInput)); !reflect.DeepEqual(replayed, first) {
			t.Fatal("a later reviewer completion replaced the first reviewer's original partial-quorum receipt")
		}
	}
	if after := snapshotM24KeyedRequestEffects(t, ctx, pool); !reflect.DeepEqual(after, committed) {
		t.Fatal("partial approval replay after later completion changed grants, mappings, sessions, counters or effects")
	}
	if effects := m24KeyedStartEffects(t, ctx, pool); effects != [6]int{0, 0, 3, 3, 3, 12} {
		t.Fatal("two reviewer approvals activated authority or duplicated native effects", effects)
	}
	var sessions, families, issuances, mappings int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.sessions),
		(SELECT count(*) FROM session_store.families),(SELECT count(*) FROM session_store.session_issuances),
		(SELECT count(*) FROM identity.request_key_mappings)`).Scan(&sessions, &families, &issuances, &mappings); err != nil || sessions != 3 || families != 3 || issuances != 0 || mappings != 2 {
		t.Fatal("two keyed reviewers issued a credential or duplicated their exact request mappings", sessions, families, issuances, mappings, err)
	}
}

type m24KeyedApprovalAuthorization struct {
	legacy          *m24Authorization
	grantID         impersonation.GrantID
	denyAdmission   bool
	denyApproval    bool
	denyRecovery    bool
	admissionChecks int
	approvalChecks  int
}

func (p *m24KeyedApprovalAuthorization) Decide(ctx context.Context, caller authorization.DecisionContext) (authorization.Decision, error) {
	denied := authorization.Decision{Outcome: authorization.Deny, Revision: p.legacy.revision}
	if err := ctx.Err(); err != nil {
		return denied, err
	}
	r := caller.Request
	if r.Resource.Type == "identity.request-admission" {
		admission, _ := r.Resource.Attributes["identity.request.admission"].Bool()
		method, _ := r.Resource.Attributes["identity.request.method"].String()
		namespace, _ := r.Resource.Attributes["identity.request.namespace"].String()
		eligible := r.Subject.ID == "approve-admin" || r.Subject.ID == "approve-admin-2" || r.Subject.ID == "request-admin"
		if !p.denyAdmission && caller.PolicyRevision == p.legacy.revision && r.Tenant == "m24-tenant" && r.Subject.Kind == authorization.SubjectUser && eligible &&
			r.Action == approveAction && r.Resource.ID == approveAction && admission && method == "POST" && namespace == "m24-keyed-approval" {
			p.admissionChecks++
			return authorization.Decision{Outcome: authorization.Allow, Revision: p.legacy.revision}, nil
		}
		return denied, nil
	}
	if r.Action != approveAction {
		return p.legacy.Decide(ctx, caller)
	}
	if recovering, _ := r.Resource.Attributes["identity.command.recovery"].Bool(); recovering {
		if p.denyRecovery {
			return denied, nil
		}
		return p.legacy.Decide(ctx, caller)
	}
	grantID, exactGrant := r.Attributes["impersonation.grant-id"].String()
	permissions, exactScope := r.Attributes[scopeAttribute].StringSet()
	// Allow the requester at policy level so native separation of duties,
	// rather than the fixture's permissions, must reject a self approval.
	eligible := r.Subject.ID == "approve-admin" || r.Subject.ID == "approve-admin-2" || r.Subject.ID == "request-admin"
	if !p.denyApproval && caller.PolicyRevision == p.legacy.revision && r.Tenant == "m24-tenant" &&
		r.Subject.Kind == authorization.SubjectUser && eligible && r.Resource.Type == "identity.user" && r.Resource.ID == "target-user" &&
		exactGrant && grantID == string(p.grantID) && exactScope && slices.Equal(permissions, []string{"address.read", "profile.read"}) {
		p.approvalChecks++
		return authorization.Decision{Outcome: authorization.Allow, Revision: p.legacy.revision}, nil
	}
	return denied, nil
}
