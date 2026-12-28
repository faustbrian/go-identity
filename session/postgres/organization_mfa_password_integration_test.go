//go:build integration

package postgres

import (
	"bytes"
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// testOrganizationMFAPasswordSession stores a selected organization on the
// genuine password/MFA session s (bearer, no CSRF) and proves that only the
// explicit combined profile observes and revokes it, with the factor
// generation fenced on each path. The caller restores its own record.
func testOrganizationMFAPasswordSession(t *testing.T, ctx context.Context, pool *database.Pool, repository Config, validation session.ServiceConfig, profile IdentifierAdmissionConfig, s session.SessionSpec, factor session.MFAAuthentication, request session.GetRequest) {
	t.Helper()
	m, _ := factor.Bindings()
	now := validation.Clock.Now()
	selectedSpec := s
	vector, _ := selectedSpec.Authority.Bindings()
	vector.ActiveOrganizationID = "selected-mfa-a"
	vector.Organization = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "organization:owner-seam-mfa", Version: 4}}
	selectedSpec.Authority, _ = session.NewAuthoritySnapshot(vector)
	selected, err := session.NewSessionWithPasswordMFA(selectedSpec, factor)
	if m.Method == "recovery-code" {
		// A recovery-code completion may not carry an organization.
		if err == nil {
			t.Fatal("selected recovery-code password/MFA record constructed")
		}
		return
	}
	if m.Method != "totp" {
		// OTP and security-key completions may carry an organization; storage
		// admits them only after OrganizationMFAPasswordFactorRecordMigrationSource,
		// which its own PG test proves.
		if err != nil {
			t.Fatal("selected password/MFA record refused", m.Method, err)
		}
		return
	}
	if err != nil {
		t.Fatal("selected password/MFA record", err)
	}
	payload, _, err := encodeRecord(selected)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET record=$3 WHERE tenant_id=$1 AND session_id=$2`, string(s.TenantID), s.SessionID, payload)
	if err != nil {
		t.Fatal("selected password/MFA storage", err)
	}
	owner := &organizationReaderOwner{observation: OrganizationSessionAuthorityObservation{OrganizationID: vector.ActiveOrganizationID, Authority: vector.Organization.Binding, ReadStartedAt: now.Add(-5 * time.Second), ValidUntil: now.Add(10 * time.Second)}}
	organization := OrganizationPasswordSessionAdmission{Profile: profile, Authority: owner}
	admission := SelectedSessionAdmissionConfig{SingleFactor: SingleFactorSessionAdmissionConfig{Verified: &profile}, MFAPassword: &profile, OrganizationPassword: &organization}
	unselected, err := NewSelectedSessionService(pool, SelectedSessionServiceConfig{Repository: repository, Validation: validation, Admission: admission})
	if err != nil {
		t.Fatal(err)
	}
	admission.OrganizationMFAPassword = true
	reader, err := NewSelectedSessionService(pool, SelectedSessionServiceConfig{Repository: repository, Validation: validation, Admission: admission})
	if err != nil {
		t.Fatal(err)
	}
	if denied, err := unselected.Get(ctx, request); err != nil || denied.Authenticated {
		t.Fatal("selected password/MFA session admitted without its explicit profile", err)
	}
	factorOnly, err := NewMFAPasswordSessionService(pool, SessionServiceConfig{Repository: repository, Profile: profile, Validation: validation})
	if err != nil {
		t.Fatal(err)
	}
	if denied, err := factorOnly.Get(ctx, request); err != nil || denied.Authenticated {
		t.Fatal("factor-only reader dropped the selected organization", err)
	}
	got, err := reader.Get(ctx, request)
	observedFactor, factorErr := got.Session.MFAAuthentication().Bindings()
	observedSpec, _ := got.Session.Bindings()
	observedVector, _ := observedSpec.Authority.Bindings()
	if err != nil || factorErr != nil || !got.Authenticated || observedFactor != m || observedVector.Organization != vector.Organization || observedVector.ActiveOrganizationID != vector.ActiveOrganizationID || owner.calls != 1 || !got.ValidUntil().Equal(now.Add(10*time.Second-validation.ClockUncertainty)) {
		t.Fatal("selected password/MFA session lost its factor, organization or deadline", err)
	}
	moveFactor := func(t *testing.T, version uint64) {
		t.Helper()
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=$3::numeric WHERE tenant_id=$1 AND user_id=$2`, string(s.TenantID), string(s.UserID), strconv.FormatUint(version, 10)); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("observe fences the factor generation", func(t *testing.T) {
		moveFactor(t, m.FactorAuthorityVersion+1)
		defer moveFactor(t, m.FactorAuthorityVersion)
		if denied, err := reader.Get(ctx, request); err != nil || denied.Authenticated {
			t.Fatal("selected password/MFA session survived a factor generation change", err)
		}
	})
	t.Run("observe fences the organization", func(t *testing.T) {
		owner.err = session.ErrUnauthenticated
		defer func() { owner.err = nil }()
		if denied, err := reader.Get(ctx, request); err != nil || denied.Authenticated {
			t.Fatal("selected password/MFA session survived membership removal", err)
		}
	})
	t.Run("rotation stays refused", func(t *testing.T) {
		native, err := NewRepository(pool, repository)
		if err != nil {
			t.Fatal(err)
		}
		issue := IssueAdmissionConfig(profile)
		native.issueAdmission, native.rotationPasswordTOTP, native.rotationPasswordOTP, native.rotationPasswordRecovery = &issue, true, true, true
		b := revokeBinding()
		b.TenantID, b.UserID, b.ActorID, b.RecordID = s.TenantID, s.UserID, identity.ActorID(s.UserID), s.SessionID
		if _, err := native.rotationRecordAdmission(selected, b); err == nil {
			t.Fatal("rotation admitted a selected password/MFA session, dropping its organization")
		}
	})
	t.Run("selection effect fences the factor generation", func(t *testing.T) {
		testOrganizationMFASelectionEffect(t, ctx, pool, repository, validation, profile, s, factor, payload, moveFactor)
	})
	t.Run("revoke fences the factor generation", func(t *testing.T) {
		testOrganizationMFAPasswordRevocation(t, ctx, pool, repository, validation, profile, reader, &organization, got, selectedSpec, factor, moveFactor)
	})
	t.Run("revoke-other fences the organization", func(t *testing.T) {
		testOrganizationMFAPasswordRevokeOther(t, ctx, pool, repository, validation, profile, reader, owner, &organization, request)
	})
}

// testOrganizationMFAPasswordRevokeOther runs the selected password/MFA
// session's revoke-other in real coordinator Work with the organization's
// current session authority withdrawn after the read. The set is admitted up
// to the in-Work organization fence, which refuses it, and nothing is revoked.
// It never commits: the shared fixture's later steps need every session, and
// the committing set is proven by the enterprise rows.
func testOrganizationMFAPasswordRevokeOther(t *testing.T, ctx context.Context, pool *database.Pool, repository Config, validation session.ServiceConfig, profile IdentifierAdmissionConfig, reader *session.SessionService, owner *organizationReaderOwner, organization *OrganizationPasswordSessionAdmission, request session.GetRequest) {
	t.Helper()
	var installed bool
	if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('session_store.set_revocations') IS NOT NULL`).Scan(&installed); err != nil {
		t.Fatal(err)
	}
	if !installed {
		history, err := (RevokeSetMigrationSource{Schema: repository.Schema, Version: 40}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, history[0].UpSQL()); err != nil {
			t.Fatal("set revocation storage", err)
		}
	}
	execution := IssueExecutorConfig{Repository: repository, Profile: IssueAdmissionConfig(profile), Coordinator: kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}}, Authorization: revokeQueryPolicy{}, Clock: validation.Clock, PolicyID: revokeBinding().PolicyID, PolicyVersion: 1, AuditRetentionVersion: 1}
	if _, err := NewRevokeSetExecutor(pool, RevokeSetExecutorConfig{Execution: execution, Sessions: reader, OrganizationPassword: organization, OrganizationMFAPassword: true}); err == nil {
		t.Fatal("organization MFA set selected without MFAPassword")
	}
	executor, err := NewRevokeSetExecutor(pool, RevokeSetExecutorConfig{Execution: execution, Sessions: reader, MFAPassword: &profile, OrganizationPassword: organization, OrganizationMFAPassword: true})
	if err != nil {
		t.Fatal(err)
	}
	prepare := func() session.RevokeSetRequest {
		t.Helper()
		caller, err := reader.Get(ctx, request)
		if err != nil || !caller.Authenticated {
			t.Fatal("selected password/MFA caller cannot authenticate", err)
		}
		spec, _ := caller.Session.Bindings()
		op := session.RevokeOtherOperation()
		b := revokeBinding()
		b.CommandID, _ = identity.NewCommandID()
		b.TenantID, b.UserID, b.ActorID, b.RecordID = spec.TenantID, spec.UserID, identity.ActorID(spec.UserID), spec.SessionID
		b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
		command, err := session.NewRevokeOtherCommand(b, caller.Session, 100)
		if err != nil {
			t.Fatal(err)
		}
		prepared, err := reader.PrepareRevokeSet(caller, command)
		if err != nil {
			t.Fatal("selected password/MFA set preparation", err)
		}
		return prepared
	}
	active := func() (sessions, sets int) {
		t.Helper()
		if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.sessions WHERE state='active'),(SELECT count(*) FROM session_store.set_revocations)`).Scan(&sessions, &sets); err != nil {
			t.Fatal(err)
		}
		return sessions, sets
	}
	beforeSessions, beforeSets := active()
	pending := prepare()
	owner.requireErr, owner.requires = identity.ForbiddenError{}, 0
	denied, err := executor.ExecuteRevokeSet(ctx, pending)
	reached := owner.requires
	owner.requireErr = nil
	if err == nil || denied.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("the set reused a withdrawn organization authority", err)
	}
	if reached == 0 {
		t.Fatal("the set was refused before its in-Work organization fence", err)
	}
	if sessions, sets := active(); sessions != beforeSessions || sets != beforeSets {
		t.Fatal("the refused set revoked sessions or kept history", sessions, sets)
	}
}

// A password/MFA record is too large to retain separately as caller and
// target, so a distinct owned copy of the selected session revokes itself.
// The factor generation is fenced by the caller's re-observation and by the
// target's Work admission.
func testOrganizationMFAPasswordRevocation(t *testing.T, ctx context.Context, pool *database.Pool, repository Config, validation session.ServiceConfig, profile IdentifierAdmissionConfig, reader *session.SessionService, organization *OrganizationPasswordSessionAdmission, _ session.GetResult, original session.SessionSpec, factor session.MFAAuthentication, moveFactor func(*testing.T, uint64)) {
	t.Helper()
	m, _ := factor.Bindings()
	selectedSpec := original
	selectedSpec.SessionID = "organization-mfa-revocation-target"
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	selectedSpec.Lookup, err = token.Digest(validation.LookupKeys[0], string(selectedSpec.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	v, _ := selectedSpec.Authority.Bindings()
	keys, err := SessionAuthorityKeys(selectedSpec.TenantID, selectedSpec.UserID, selectedSpec.FamilyID, selectedSpec.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	v.Session.ScopeKey = keys.Session
	selectedSpec.Authority, _ = session.NewAuthoritySnapshot(v)
	target, err := session.NewSessionWithPasswordMFA(selectedSpec, factor)
	if err != nil {
		t.Fatal(err)
	}
	wire, expiry, err := encodeRecord(target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,$5::numeric,$6::numeric,'active',$7,$8,$9,$10::jsonb)`, string(selectedSpec.TenantID), selectedSpec.SessionID, string(selectedSpec.UserID), selectedSpec.FamilyID, strconv.FormatUint(selectedSpec.Version, 10), strconv.FormatUint(selectedSpec.FamilyVersion, 10), int64(selectedSpec.Lookup.KeyVersion), selectedSpec.Lookup.Sum[:], expiry, string(wire)); err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal(err)
	}
	observe := func() session.GetResult {
		t.Helper()
		got, err := reader.Get(ctx, session.GetRequest{TenantID: selectedSpec.TenantID, Credential: credential})
		if err != nil || !got.Authenticated {
			t.Fatal("owned selected password/MFA copy cannot authenticate", err)
		}
		return got
	}
	execution := IssueExecutorConfig{Repository: repository, Profile: IssueAdmissionConfig(profile), Coordinator: kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}}, Authorization: revokeQueryPolicy{}, Clock: validation.Clock, PolicyID: revokeBinding().PolicyID, PolicyVersion: 1, AuditRetentionVersion: 1}
	if _, err := NewRevokeOneExecutor(pool, RevokeOneExecutorConfig{Execution: execution, Sessions: reader, OrganizationPassword: organization, OrganizationMFAPassword: true}); err == nil {
		t.Fatal("organization MFA revocation selected without MFAPassword")
	}
	unselected, err := NewRevokeOneExecutor(pool, RevokeOneExecutorConfig{Execution: execution, Sessions: reader, MFAPassword: &profile, OrganizationPassword: organization})
	if err != nil {
		t.Fatal(err)
	}
	executor, err := NewRevokeOneExecutor(pool, RevokeOneExecutorConfig{Execution: execution, Sessions: reader, MFAPassword: &profile, OrganizationPassword: organization, OrganizationMFAPassword: true})
	if err != nil {
		t.Fatal(err)
	}
	prepare := func() session.RevokeOneRequest {
		t.Helper()
		b := revokeBinding()
		op := session.RevokeOneOperation()
		b.CommandID, _ = identity.NewCommandID()
		b.TenantID, b.UserID, b.ActorID, b.RecordID = selectedSpec.TenantID, selectedSpec.UserID, identity.ActorID(selectedSpec.UserID), selectedSpec.SessionID
		b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
		caller := observe()
		command, err := session.NewRevokeOneCommand(b, caller.Session)
		if err != nil {
			t.Fatal(err)
		}
		request, err := reader.PrepareRevokeOne(caller, command)
		if err != nil {
			t.Fatal("selected password/MFA caller preparation", err)
		}
		return request
	}
	unchanged := func(t *testing.T, why string) {
		t.Helper()
		if stored, err := executor.owned.native.Get(ctx, selectedSpec.TenantID, selectedSpec.SessionID); err != nil || stored.Revoked || stored.FamilyRevoked {
			t.Fatal(why, err)
		}
	}
	if denied, err := unselected.ExecuteRevokeOne(ctx, prepare()); err == nil || denied.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("selected password/MFA session revoked without its explicit profile", err)
	}
	unchanged(t, "unselected profile changed the session")
	request := prepare()
	moveFactor(t, m.FactorAuthorityVersion+1)
	denied, err := executor.ExecuteRevokeOne(ctx, request)
	moveFactor(t, m.FactorAuthorityVersion)
	if err == nil || denied.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("revocation ignored a factor generation change", err)
	}
	unchanged(t, "denied revocation changed the session")
	result, err := executor.ExecuteRevokeOne(ctx, prepare())
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("selected password/MFA session could not revoke itself", err)
	}
	if stored, err := executor.owned.native.Get(ctx, selectedSpec.TenantID, selectedSpec.SessionID); err != nil || !stored.Revoked || stored.FamilyRevoked {
		t.Fatal("selected password/MFA revocation missing", err)
	}
}

// testOrganizationMFASelectionEffect runs genuine organization selections of
// the unselected password/TOTP session s through NewOrganizationMFASelectionEffect
// in real coordinator Work. Only the organization owner seam is controlled.
// It refuses after a factor generation change and commits at the current one,
// then restores the selected record the caller stored.
func testOrganizationMFASelectionEffect(t *testing.T, ctx context.Context, pool *database.Pool, repository Config, validation session.ServiceConfig, profile IdentifierAdmissionConfig, s session.SessionSpec, factor session.MFAAuthentication, selectedPayload []byte, moveFactor func(*testing.T, uint64)) {
	t.Helper()
	m, _ := factor.Bindings()
	var installed bool
	if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('session_store.organization_selections') IS NOT NULL`).Scan(&installed); err != nil {
		t.Fatal(err)
	}
	if !installed {
		history, err := (OrganizationSelectionMigrationSource{Schema: repository.Schema, Version: 101}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal(err)
			}
		}
	}
	source, err := session.NewSessionWithPasswordMFA(s, factor)
	if err != nil {
		t.Fatal(err)
	}
	write := func(payload []byte, version uint64) {
		t.Helper()
		if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET version=$1::numeric,record=$2 WHERE tenant_id=$3 AND session_id=$4`, strconv.FormatUint(version, 10), payload, string(s.TenantID), s.SessionID); err != nil {
			t.Fatal(err)
		}
	}
	unselected, _, err := encodeRecord(source)
	if err != nil {
		t.Fatal(err)
	}
	write(unselected, s.Version)
	defer write(selectedPayload, s.Version)
	single, err := NewOrganizationSelectionEffect(repository, OrganizationPasswordSessionAdmission{Profile: profile, Authority: selectedOrganizationOwnerSeam{}})
	if err != nil {
		t.Fatal(err)
	}
	effect, err := NewOrganizationMFASelectionEffect(repository, OrganizationPasswordSessionAdmission{Profile: profile, Authority: selectedOrganizationOwnerSeam{}})
	if err != nil {
		t.Fatal(err)
	}
	native, err := NewRepository(pool, repository)
	if err != nil {
		t.Fatal(err)
	}
	coordinatorConfig := kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}}
	query := kernel.CommandQueryPolicy{Authorization: revokeQueryPolicy{}, Clock: validation.Clock, PolicyVersion: 1}
	coordinatorConfig.QueryPolicy, coordinatorConfig.AdmissionPolicy = &query, &query
	run := func(e *OrganizationSelectionEffect) (identity.CommandResult, session.Session, error) {
		t.Helper()
		b := revokeBinding()
		b.CommandID, _ = identity.NewCommandID()
		b.TenantID, b.UserID, b.ActorID, b.RecordID = s.TenantID, s.UserID, identity.ActorID(s.UserID), s.SessionID
		op := session.OrganizationSelectionOperation()
		b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
		transition, err := session.NewOrganizationSelectionCommand(b, source, session.ActiveOrganizationSelection{TenantID: s.TenantID, SessionID: s.SessionID, SessionVersion: session.SessionVersion(s.Version), OrganizationID: "selected-a", Authority: session.AuthorityBinding{ScopeKey: "organization:owner-seam-a", Version: 9}})
		if err != nil {
			t.Fatal(err)
		}
		fields, err := OrganizationSelectionFields(transition, time.Now().UTC().Add(19*time.Second).Truncate(time.Microsecond))
		if err != nil {
			t.Fatal(err)
		}
		command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields})
		if err != nil {
			t.Fatal(err)
		}
		p := &organizationSelectionOwnerPhase{effect: e, command: command}
		domain, _ := kernel.NewRepository(pool, kernel.Config{MaximumDuration: time.Second})
		a, _ := auditpg.NewIdentityContributor(auditpg.Config{})
		l, _ := lifecyclepg.NewContributor()
		registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, a, l, p})
		if err != nil {
			t.Fatal(err)
		}
		coordinator, err := kernel.NewCoordinator(pool, registry, coordinatorConfig)
		if err != nil {
			t.Fatal(err)
		}
		builder, _ := audit.NewBuilder(audit.BuilderConfig{})
		seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: "identity.organization.change_active", Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "session", ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "session", "aggregate.id": b.RecordID, "aggregate.before_version": strconv.FormatUint(s.Version, 10), "aggregate.after_version": strconv.FormatUint(s.Version+1, 10), "retention.class": "protected"}})
		if err != nil {
			t.Fatal(err)
		}
		digest, err := kernel.FeatureAuditBindingDigest(b, op, "session", seed)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := coordinator.PrepareCommandPlan(b, command, kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "session", Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, Lifecycle: &kernel.LifecyclePlan{EventType: "session.organization_changed.v1", BeforeVersion: s.Version, AfterVersion: s.Version + 1}, Audits: []kernel.AuditPlan{{EventType: "identity.organization.change_active", SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}})
		if err != nil {
			t.Fatal(err)
		}
		reservation, _, err := coordinator.ReserveCommand(ctx, b, command, plan)
		if err != nil {
			t.Fatal(err)
		}
		work, err := coordinator.Begin(ctx, reservation)
		if err != nil {
			t.Fatal(err)
		}
		provisional, err := coordinator.ApplyFeature(ctx, work, command)
		var result identity.CommandResult
		if err != nil {
			result, err = coordinator.Abort(work, err)
		} else {
			result, err = coordinator.Commit(work, provisional)
		}
		spec, _ := transition.Bindings()
		return result, spec.Successor, err
	}
	unchanged := func(why string) {
		t.Helper()
		stored, err := native.Get(ctx, s.TenantID, s.SessionID)
		got, _, _ := encodeRecord(stored.Session)
		if err != nil || !bytes.Equal(got, unselected) {
			t.Fatal(why, err)
		}
	}
	if result, _, err := run(single); err == nil || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("the single-factor selection effect selected for a password/TOTP session", err)
	}
	unchanged("refused single-factor selection changed the session")
	moveFactor(t, m.FactorAuthorityVersion+1)
	result, _, err := run(effect)
	moveFactor(t, m.FactorAuthorityVersion)
	if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("organization selection ignored a factor generation change", err)
	}
	unchanged("refused selection changed the session")
	result, successor, err := run(effect)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("a password/TOTP session could not select an organization at its factor generation", err)
	}
	stored, err := native.Get(ctx, s.TenantID, s.SessionID)
	got, _, _ := encodeRecord(stored.Session)
	want, _, _ := encodeRecord(successor)
	if err != nil || !bytes.Equal(got, want) || stored.Session.MFAAuthentication() == (session.MFAAuthentication{}) {
		t.Fatal("committed selection did not store the exact successor with its factor", err)
	}
}
