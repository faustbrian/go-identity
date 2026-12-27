//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// This native SQL seam owns only verifier state. It proves the real coordinator
// transaction, not production password detection or audit/outbox interoperability.
type compromiseNativePhase struct {
	fail, wrongReceipt bool
	cascade            PasswordCompromiseCascadePolicy
	// consumer, when set, is a consumer contributor the owner tries to
	// scope itself as during its own ApplyFeature; ownerScope keeps the
	// refusal.
	consumer   PasswordCompromiseConsumerContributor
	ownerScope error
}

// compromiseConsumerPhase is a registered synchronous consumer contributor.
type compromiseConsumerPhase struct {
	consumer   string
	descriptor ContributorDescriptor
	outcome    StatusConsumerOutcome
	fail       bool
	panics     bool
	// foreign is another consumer this one tries to scope itself as.
	foreign PasswordCompromiseConsumerContributor
	calls   int
	// recovered keeps the last recovery answer, for diagnosis.
	recovered  RecoveryStatus
	recoverErr error
}

func (p *compromiseConsumerPhase) Descriptor() ContributorDescriptor  { return p.descriptor }
func (p *compromiseConsumerPhase) PasswordCompromiseConsumer() string { return p.consumer }
func (p *compromiseConsumerPhase) ApplyPasswordCompromiseConsumer(ctx context.Context, w Work) (StatusConsumerOutcome, error) {
	p.calls++
	b, life, err := w.PasswordCompromiseConsumerScope(p)
	if err != nil || b.OperationID != identity.PasswordCompromiseOperationID || life.EventType != "password.compromised.v1" {
		return "", identity.UnavailableError{}
	}
	if p.foreign != nil {
		if _, _, err := w.PasswordCompromiseConsumerScope(p.foreign); err == nil {
			return StatusConsumerApplied, nil
		}
		return "", identity.ForbiddenError{}
	}
	if p.panics {
		panic("consumer effect")
	}
	if p.fail {
		return "", identity.ConflictError{}
	}
	return p.outcome, nil
}
func (p *compromiseConsumerPhase) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	p.recovered, p.recoverErr = w.RecoverPasswordCompromiseConsumer(ctx, p)
	return p.recovered, p.recoverErr
}

type stagedCompromiseOutcome struct {
	consumer string
	outcome  StatusConsumerOutcome
}

func (p *compromiseNativePhase) PasswordCompromiseCascadePolicy() PasswordCompromiseCascadePolicy {
	return p.cascade
}

var _ PasswordCompromiseCascadeContributor = (*compromiseNativePhase)(nil)

func (*compromiseNativePhase) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}
}
func (*compromiseNativePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{{Owner: "identity/password", OperationID: "identity.password.mark-compromised", SchemaID: "password-compromise", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}}
}
func (*compromiseNativePhase) CredentialCompromise(c identity.Command) (CredentialCompromiseIntent, error) {
	s, ok := c.Feature()
	if !ok {
		return CredentialCompromiseIntent{}, invalidCredentialCompromise()
	}
	return decodeCredentialCompromise(s)
}
func (p *compromiseNativePhase) ValidateFeatureCommand(c identity.Command, plan CommandPlan) error {
	s, ok := c.Feature()
	if !ok || s.Operation != p.FeatureOperations()[0] || len(s.Fields) != 10 && len(s.Fields) != 11 || len(plan.Audits) != 1 || plan.Audits[0].EventType != "identity.password.mark_compromised" {
		return invalidPlan()
	}
	for _, f := range s.Fields {
		if f.Name == "reason" && f.Value.Kind == identity.FeatureText && f.Value.Text == "confirmed-compromise" {
			return nil
		}
	}
	return invalidPlan()
}
func (p *compromiseNativePhase) ApplyFeature(ctx context.Context, w Work, c identity.Command) (identity.FeatureReceipt, error) {
	s, _ := c.Feature()
	intent, err := p.CredentialCompromise(c)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	n, err := w.Exec(ctx, `UPDATE public.identity_test_compromise_native SET disabled=true,command_id=$4 WHERE tenant_id=$1 AND user_id=$2 AND credential_id=$3 AND disabled=false`, string(s.Binding.TenantID), string(s.Binding.UserID), s.Binding.RecordID, string(s.Binding.CommandID))
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 || p.fail {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	if p.consumer != nil {
		_, _, p.ownerScope = w.PasswordCompromiseConsumerScope(p.consumer)
	}
	r := identity.FeatureReceipt{Operation: s.Operation, BeforeVersion: intent.Credential.Version, AfterVersion: intent.Credential.Version + 1}
	if p.wrongReceipt {
		r.AfterVersion++
	}
	return r, nil
}
func (*compromiseNativePhase) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	return recoveryTestEvidence(ctx, w, "public.identity_test_compromise_native")
}

type compromiseOutboxPhase struct{ recoveryLifecyclePhase }

// freeTextCompromiseAudit is the audit contributor of a composition that
// stores audit free text: it records what the kernel staged with each record.
type freeTextCompromiseAudit struct {
	recoveryAuditPhase
	free      []AuditFreeText
	reference string
}

func (p *freeTextCompromiseAudit) PersistAudits(ctx context.Context, w Work) error {
	staged, err := w.StagedAudits()
	if err != nil {
		return err
	}
	for _, s := range staged {
		p.free = append(p.free, s.FreeText...)
		p.reference = s.Record.Attributes()["admin.reason"]
	}
	return p.recoveryAuditPhase.PersistAudits(ctx, w)
}

func (*freeTextCompromiseAudit) PersistsAuditFreeText() {}

// plainCompromiseAudit is an audit contributor that stores no free text; it
// records the admin.reason attribute of what the kernel staged.
type plainCompromiseAudit struct {
	recoveryAuditPhase
	reference string
	staged    int
}

func (p *plainCompromiseAudit) PersistAudits(ctx context.Context, w Work) error {
	staged, err := w.StagedAudits()
	if err != nil {
		return err
	}
	for _, s := range staged {
		p.staged++
		p.reference = s.Record.Attributes()["admin.reason"]
	}
	return p.recoveryAuditPhase.PersistAudits(ctx, w)
}

func (p *compromiseOutboxPhase) PersistCredentialCompromise(ctx context.Context, w Work) error {
	r, err := w.StagedCredentialCompromise()
	if err != nil {
		return err
	}
	if err := p.PersistLifecycle(ctx, w); err != nil {
		return err
	}
	_, err = w.Exec(ctx, `INSERT INTO public.identity_test_compromise_epochs(command_id,user_before,user_after,epoch_before,epoch_after,record_before,record_after) VALUES($1,$2::numeric,$3::numeric,$4::numeric,$5::numeric,$6::numeric,$7::numeric)`, string(w.state.binding.CommandID), strconv.FormatUint(r.BeforeUserVersion, 10), strconv.FormatUint(r.AfterUserVersion, 10), strconv.FormatUint(r.BeforeAuthorityVersion, 10), strconv.FormatUint(r.AfterAuthorityVersion, 10), strconv.FormatUint(r.BeforeCredentialVersion, 10), strconv.FormatUint(r.Credential.Version, 10))
	return err
}

func testCredentialCompromise(t *testing.T, ctx context.Context, pool *database.Pool, repo *Repository) {
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_compromise_native(tenant_id text,user_id text,credential_id text,disabled boolean NOT NULL,command_id text UNIQUE,PRIMARY KEY(tenant_id,user_id,credential_id));CREATE TABLE public.identity_test_compromise_epochs(command_id text PRIMARY KEY,user_before numeric,user_after numeric,epoch_before numeric,epoch_after numeric,record_before numeric,record_after numeric);`); err != nil {
		t.Fatal(err)
	}
	// The password compromise cascade's storage: the identifier cascade columns
	// it extends, then its own scope arm.
	cascadeHistory, err := (PasswordCompromiseCascadeMigrationSource{Base: IdentifierRemovalCascadeMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}, Version: 12, ValidationVersion: 13}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range cascadeHistory[len(cascadeHistory)-3:] {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install the password compromise cascade storage", step.Name(), err)
		}
	}
	acknowledgements, err := (StatusConsumerAcknowledgementMigrationSource{Version: 14}).Load(ctx)
	if err != nil || len(acknowledgements) != 1 {
		t.Fatal("status consumer acknowledgement history", err)
	}
	if _, err := pool.Raw().Exec(ctx, acknowledgements[0].UpSQL()); err != nil {
		t.Fatal("install the status consumer acknowledgements", err)
	}
	contracts := map[string]StatusConsumerContract{}
	for i, id := range identity.PasswordCompromiseConsumers() {
		contracts[id] = StatusConsumerContract{Version: 1, Fingerprint: [32]byte{byte(i + 1)}}
	}
	cascadePolicy, err := NewPasswordCompromiseCascadePolicy(PasswordCompromiseCascadeConfig{PolicyVersion: 41, MaximumDuration: time.Hour, ConsumerContracts: contracts})
	if err != nil {
		t.Fatal(err)
	}
	policyField, err := PasswordCompromiseCascadePolicyField(cascadePolicy)
	if err != nil {
		t.Fatal(err)
	}
	native, auditing, outbox := &compromiseNativePhase{cascade: cascadePolicy}, &recoveryAuditPhase{}, &compromiseOutboxPhase{}
	sessions := &compromiseConsumerPhase{consumer: "identity/session", descriptor: ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.password-compromise", Version: 1}}
	factors := &compromiseConsumerPhase{consumer: "identity/mfa", descriptor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa.password-compromise", Version: 1}}
	registry, err := NewContributorRegistry([]Contributor{repo, auditing, outbox, native, sessions, factors})
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCoordinator(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: &CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	})}})
	if err != nil {
		t.Fatal(err)
	}
	freeAudit := &freeTextCompromiseAudit{}
	freeRegistry, err := NewContributorRegistry([]Contributor{repo, freeAudit, outbox, native, sessions, factors})
	if err != nil {
		t.Fatal(err)
	}
	freeCoordinator, err := NewCoordinator(pool, freeRegistry, CoordinatorConfig{MaximumDuration: time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: &CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	})}})
	if err != nil {
		t.Fatal(err)
	}
	plainAudit := &plainCompromiseAudit{}
	plainRegistry, err := NewContributorRegistry([]Contributor{repo, plainAudit, outbox, native, sessions, factors})
	if err != nil {
		t.Fatal(err)
	}
	plainCoordinator, err := NewCoordinator(pool, plainRegistry, CoordinatorConfig{MaximumDuration: time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: &CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	})}})
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"commit", "free-text-reason", "reason-without-free-text", "native-failure", "receipt-failure", "audit-failure", "outbox-failure", "stale-user", "stale-epoch", "stale-record", "banned", "terminal", "disabled", "full-width", "recovery-negative", "recovery-retained", "recovery-missing", "no-cascade-policy", "consumer-error", "consumer-panic", "consumer-limited", "consumer-foreign-scope", "omitted-consumer"} {
		t.Run(scenario, func(t *testing.T) {
			native.fail, native.wrongReceipt = scenario == "native-failure", scenario == "receipt-failure"
			// An owner without the cascade policy its command binds cannot commit.
			native.cascade = cascadePolicy
			// The compromise owner applied these consumers' effects in its Work.
			native.consumer, native.ownerScope = sessions, nil
			for _, consumer := range []*compromiseConsumerPhase{sessions, factors} {
				consumer.fail, consumer.panics, consumer.foreign, consumer.calls = false, false, nil, 0
			}
			sessions.outcome, factors.outcome = StatusConsumerApplied, StatusConsumerNotApplicable
			switch scenario {
			case "consumer-error":
				sessions.fail = true
			case "consumer-panic":
				factors.panics = true
			case "consumer-limited":
				sessions.outcome = StatusConsumerLimited
			case "consumer-foreign-scope":
				sessions.foreign = factors
			}
			if scenario == "no-cascade-policy" {
				native.cascade = PasswordCompromiseCascadePolicy{}
			}
			auditing.fail, outbox.fail = scenario == "audit-failure", scenario == "outbox-failure"
			b := codecBinding()
			b.CommandID, err = identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			id, e := identity.NewSubjectID()
			if e != nil {
				t.Fatal(e)
			}
			b.UserID, b.RecordID = identity.UserID(id), "compromised"
			op := native.FeatureOperations()[0]
			b.OperationID, b.SchemaID = op.OperationID, op.SchemaID
			intent := CredentialCompromiseIntent{Credential: identity.CredentialRef{ID: identity.CredentialID(b.RecordID), TenantID: b.TenantID, UserID: b.UserID, Kind: identity.CredentialPassword, Owner: op.Owner, Version: 7}, ExpectedUserVersion: 11, ExpectedAuthorityVersion: 13}
			if scenario == "full-width" {
				intent.ExpectedAuthorityVersion = 18446744073709551614
			}
			storedUser, storedEpoch, storedRecord := intent.ExpectedUserVersion, intent.ExpectedAuthorityVersion, intent.Credential.Version
			status, enabled := "active", true
			if scenario == "banned" {
				status = "banned"
			}
			if scenario == "terminal" {
				status = "deleted"
			}
			if scenario == "disabled" {
				enabled = false
			}
			if scenario == "stale-user" {
				storedUser++
			}
			if scenario == "stale-epoch" {
				storedEpoch++
			}
			if scenario == "stale-record" {
				storedRecord++
			}
			if _, e := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,credential_version,identifier_version,authority_version) VALUES($1,$2,$3,$4::numeric,$5::numeric,17,19)`, string(b.TenantID), string(b.UserID), status, strconv.FormatUint(storedUser, 10), strconv.FormatUint(storedEpoch, 10)); e != nil {
				t.Fatal(e)
			}
			if _, e := pool.Raw().Exec(ctx, `INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled,expires_at) VALUES($1,$2,$3,1,'identity/password',$4::numeric,$5,clock_timestamp()-interval '1 day')`, string(b.TenantID), string(b.UserID), b.RecordID, strconv.FormatUint(storedRecord, 10), enabled); e != nil {
				t.Fatal(e)
			}
			if _, e := pool.Raw().Exec(ctx, `INSERT INTO public.identity_test_compromise_native VALUES($1,$2,$3,false,NULL)`, string(b.TenantID), string(b.UserID), b.RecordID); e != nil {
				t.Fatal(e)
			}
			fields, e := CredentialCompromiseFields(intent)
			if e != nil {
				t.Fatal(e)
			}
			fields = append(fields, identity.FeatureField{Name: "reason", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "confirmed-compromise"}}, policyField)
			// The real plan path stages an operator reason only for an owner
			// that binds one, in a composition that stores audit free text.
			c, registry := c, registry
			if scenario == "free-text-reason" || scenario == "reason-without-free-text" {
				fields = append(fields, identity.FeatureField{Name: "admin.reason", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "operator reason naming the user"}})
			}
			if scenario == "free-text-reason" {
				c, registry = freeCoordinator, freeRegistry
				freeAudit.free, freeAudit.reference = nil, ""
			}
			if scenario == "reason-without-free-text" {
				c, registry = plainCoordinator, plainRegistry
				plainAudit.reference, plainAudit.staged = "", 0
			}
			command := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields})
			_, _, plan := featurePlanFixture(t)
			plan.Contributors, plan.SubjectType, plan.Feature = registry.Descriptors(), "credential", &FeatureRegistration{Contributor: native.Descriptor(), Operation: op}
			plan.Audits[0].EventType, plan.Audits[0].RetentionClass = "identity.password.mark_compromised", "protected"
			plan.Lifecycle = &LifecyclePlan{EventType: "password.compromised.v1", BeforeVersion: intent.Credential.Version, AfterVersion: intent.Credential.Version + 1}
			seed, e := securityMutationAudit(ctx, b, 7, 8, time.Now().UTC().Truncate(time.Microsecond), "committed", plan.Audits[0].EventType, "credential", b.RecordID, "protected", true)
			if e != nil {
				t.Fatal(e)
			}
			plan.Audits[0].BindingDigest, e = FeatureAuditBindingDigest(b, op, "credential", seed)
			if e != nil {
				t.Fatal(e)
			}
			if scenario == "omitted-consumer" {
				// A compromise plan cannot skip a registered consumer.
				plan.Contributors = slices.DeleteFunc(slices.Clone(plan.Contributors), func(d ContributorDescriptor) bool { return d == factors.Descriptor() })
				if _, e := c.PrepareCommandPlan(b, command, plan); e == nil {
					t.Fatal("a plan without a registered compromise consumer was admitted")
				}
				return
			}
			plan, e = c.PrepareCommandPlan(b, command, plan)
			if e != nil {
				t.Fatal("prepare", e)
			}
			r, _, e := c.ReserveCommand(ctx, b, command, plan)
			if e != nil {
				t.Fatal("reserve", e)
			}
			if scenario == "recovery-negative" || scenario == "recovery-retained" || scenario == "recovery-missing" {
				key, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
				if _, e := pool.Raw().Exec(ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second' WHERE command_id=$1`, key); e != nil {
					t.Fatal(e)
				}
				if scenario == "recovery-retained" {
					if _, e := pool.Raw().Exec(ctx, `INSERT INTO identity.credential_compromises VALUES($1,$2,$3,$4,$5,$6,'identity/password',1,11,12,13,14,7,8)`, string(b.CommandID), key, string(b.TenantID), string(b.UserID), b.RecordID, b.OperationID); e != nil {
						t.Fatal(e)
					}
				}
				if scenario == "recovery-missing" {
					if _, e := pool.Raw().Exec(ctx, `ALTER TABLE identity.credential_compromises RENAME TO credential_compromises_hidden`); e != nil {
						t.Fatal(e)
					}
					defer func() {
						if _, e := pool.Raw().Exec(ctx, `ALTER TABLE identity.credential_compromises_hidden RENAME TO credential_compromises`); e != nil {
							t.Error("fixture restoration", e)
						}
					}()
				}
				q, caller := queryInputs(b)
				observed, e := c.RecoverCommand(ctx, q, caller)
				var unavailable identity.UnavailableError
				want := identity.CommitOutcomeInProgress
				if scenario == "recovery-negative" {
					want = identity.CommitOutcomeNotCommitted
				}
				if !errors.As(e, &unavailable) || observed.Outcome != want {
					t.Fatal("unsafe recovery conclusion", observed.Outcome, e, sessions.recovered, sessions.recoverErr, factors.recovered, factors.recoverErr)
				}
				return
			}
			w, e := c.Begin(ctx, r)
			if e != nil {
				t.Fatal(e)
			}
			result, e := c.ApplyFeature(ctx, w, command)
			if e == nil {
				result, e = c.Commit(w, result)
			} else {
				c.Abort(w, e)
			}
			success := scenario == "commit" || scenario == "banned" || scenario == "full-width" || scenario == "free-text-reason" || scenario == "reason-without-free-text"
			if success && (e != nil || result.Outcome != identity.CommitOutcomeCommitted) {
				t.Fatal("commit", e)
			}
			if scenario == "free-text-reason" && (freeAudit.reference != AuditFreeTextReference || len(freeAudit.free) != 1 || freeAudit.free[0] != (AuditFreeText{Key: "admin.reason", SubjectID: b.UserID, Text: "operator reason naming the user"})) {
				t.Fatal("the real compromise plan did not stage its reason as free text beside the reference", freeAudit.reference, freeAudit.free)
			}
			// Without a free-text contributor the reason is not recorded at
			// all: the committed record carries no admin.reason attribute.
			if scenario == "reason-without-free-text" && (plainAudit.staged != 1 || plainAudit.reference != "") {
				t.Fatal("a composition without audit free text recorded the compromise reason", plainAudit.staged, plainAudit.reference)
			}
			if scenario == "native-failure" && sessions.calls+factors.calls != 0 {
				t.Fatal("a failed owner apply must run no consumer")
			}
			if !success && e == nil {
				t.Fatal("unsafe commit")
			}
			got, e := repo.GetCredentialAuthority(ctx, identity.CredentialAuthorityQuery{TenantID: b.TenantID, UserID: b.UserID, CredentialID: identity.CredentialID(b.RecordID)})
			if e != nil {
				t.Fatal(e)
			}
			delta := uint64(0)
			if success {
				var ub, ua, eb, ea, rb, ra string
				if e := pool.Raw().QueryRow(ctx, `SELECT user_before::text,user_after::text,epoch_before::text,epoch_after::text,record_before::text,record_after::text FROM public.identity_test_compromise_epochs WHERE command_id=$1`, string(b.CommandID)).Scan(&ub, &ua, &eb, &ea, &rb, &ra); e != nil || ub != strconv.FormatUint(storedUser, 10) || ua != strconv.FormatUint(storedUser+1, 10) || eb != strconv.FormatUint(storedEpoch, 10) || ea != strconv.FormatUint(storedEpoch+1, 10) || rb != strconv.FormatUint(storedRecord, 10) || ra != strconv.FormatUint(storedRecord+1, 10) {
					t.Fatal("outbox relabeled independent dimensions", e)
				}
				delta = 1
			}
			if got.User.Version != storedUser+delta || got.AuthorityVersion != storedEpoch+delta || got.Credential.Version != storedRecord+delta || got.Enabled != (enabled && !success) || got.User.Status != identity.Status(status) {
				t.Fatal("kernel dimensions not atomic")
			}
			var disabled bool
			var retained, epochs int
			var identifiers, userEpoch string
			e = pool.Raw().QueryRow(ctx, `SELECT n.disabled,(SELECT count(*) FROM identity.credential_compromises WHERE command_id=$3),(SELECT count(*) FROM public.identity_test_compromise_epochs WHERE command_id=$3),u.identifier_version::text,u.authority_version::text FROM public.identity_test_compromise_native n JOIN identity.users u USING(tenant_id,user_id) WHERE n.tenant_id=$1 AND n.user_id=$2`, string(b.TenantID), string(b.UserID), string(b.CommandID)).Scan(&disabled, &retained, &epochs, &identifiers, &userEpoch)
			if e != nil || disabled != success || retained != int(delta) || epochs != int(delta) || identifiers != "17" || userEpoch != "19" {
				t.Fatal("native/evidence atomicity", e)
			}
			var cascades, consumers, linked int
			if e := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.status_cascades WHERE command_id=$1 AND cascade_kind='lifecycle.cascade.password_compromise' AND authority_dimension='credential' AND trigger_event_type='password.compromised.v1' AND authority_version=$2::numeric AND aggregate_version=$3::numeric AND state='pending'),
 (SELECT count(*) FROM identity.status_consumers c JOIN identity.status_cascades s USING(tenant_id,cascade_id) WHERE s.command_id=$1 AND c.state='pending'),
 (SELECT count(*) FROM identity.status_cascades WHERE command_id=$1 AND cascade_id=$4)`, string(b.CommandID), strconv.FormatUint(storedEpoch+delta, 10), strconv.FormatUint(storedUser+delta, 10), func() string {
				if result.Cascade == nil {
					return ""
				}
				return string(result.Cascade.CascadeID)
			}()).Scan(&cascades, &consumers, &linked); e != nil {
				t.Fatal(e)
			}
			if success && (cascades != 1 || consumers != len(identity.PasswordCompromiseConsumers()) || linked != 1 || result.Cascade == nil || result.Cascade.Validate(b) != nil) || !success && (cascades != 0 || consumers != 0) {
				t.Fatal("the password compromise cascade was not admitted atomically", cascades, consumers, linked)
			}
			if scenario == "commit" {
				// The kernel invoked each consumer once; the owner could not scope
				// itself as one.
				if sessions.calls != 1 || factors.calls != 1 || native.ownerScope == nil {
					t.Fatal("consumers must run once, and only as themselves", sessions.calls, factors.calls, native.ownerScope)
				}
				testStatusCascadeConsumers(t, ctx, pool, StatusCascadeConsumerScope{TenantID: b.TenantID, UserID: b.UserID, CascadeID: result.Cascade.CascadeID, CommandID: b.CommandID}, contracts,
					[]stagedCompromiseOutcome{{"identity/password", StatusConsumerApplied}, {"identity/session", StatusConsumerApplied}, {"identity/mfa", StatusConsumerNotApplicable}})
			}
			if success {
				if _, e := pool.Raw().Exec(ctx, `UPDATE identity.users SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, string(b.TenantID), string(b.UserID)); e != nil {
					t.Fatal(e)
				}
				r, replayed, e := c.ReserveCommand(ctx, b, command, plan)
				if e != nil || r.state != nil || replayed.Outcome != identity.CommitOutcomeCommitted || replayed.Feature == nil || *replayed.Feature != *result.Feature {
					t.Fatal("original receipt replay", e)
				}
			}
		})
	}
}
