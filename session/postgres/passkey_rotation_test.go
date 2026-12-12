package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

func passkeyRotationFixture(t *testing.T) (session.RotationRequest, *session.SessionService, PasskeyAdmissionConfig, kernel.CommandPlan) {
	t.Helper()
	source, binding, profile := passkeySessionFixture(t)
	s, _ := source.Bindings()
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	s.Lookup, _ = token.Digest(key, string(s.TenantID))
	source, err = session.NewSession(s)
	if err != nil {
		t.Fatal(err)
	}
	source = withCSRFState(t, source, 9)
	now := s.LastActivityAt.Add(2 * time.Minute)
	reader, err := session.NewProfileSessionService(rotationObservation{Session: source, Current: s.Authority, Active: true, ReadStartedAt: now, ValidUntil: now.Add(20 * time.Second)}, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: s.Audience, Clock: sessionReadClock(func() time.Time { return now }), MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}}, session.AuthenticationVerified, "passkey-rotation")
	if err != nil {
		t.Fatal(err)
	}
	credential, _ := session.NewCredential(session.CredentialCookie, token)
	caller, err := reader.Get(t.Context(), session.GetRequest{TenantID: s.TenantID, Credential: credential})
	if err != nil || !caller.Authenticated {
		t.Fatal("original passkey admission", err)
	}
	next := s
	next.Version++
	next.LastActivityAt = now
	next.Lookup.Sum[0] ^= 1
	vector, _ := s.Authority.Bindings()
	vector.Session.Version = next.Version
	next.Authority, _ = session.NewAuthoritySnapshot(vector)
	successor, err := session.NewSession(next)
	if err != nil {
		t.Fatal(err)
	}
	successor = withCSRFState(t, successor, 10)
	op := session.RotateOperation()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	command, err := session.NewRotateCommand(binding, source, successor)
	if err != nil {
		t.Fatal(err)
	}
	request, err := reader.PrepareRotation(caller, command)
	if err != nil {
		t.Fatal(err)
	}
	plan := kernel.CommandPlan{Feature: &kernel.FeatureRegistration{Contributor: (&Repository{}).Descriptor(), Operation: op}, SubjectType: "session", Lifecycle: &kernel.LifecyclePlan{EventType: "session.rotated.v1", BeforeVersion: s.Version, AfterVersion: next.Version}, Audits: []kernel.AuditPlan{{EventType: "identity.session.refresh", SchemaVersion: 1, Required: true, RequiredRecordCount: 1, RetentionClass: "standard"}}}
	return request, reader, profile, plan
}

type passkeyRotationAuthority struct{ calls int }

func (*passkeyRotationAuthority) ObservePasskeySession(context.Context, string, session.Session) (PasskeySessionAuthorityObservation, error) {
	return PasskeySessionAuthorityObservation{}, identity.ForbiddenError{}
}
func (a *passkeyRotationAuthority) RequirePasskeySession(context.Context, kernel.Work, kernel.FeatureExecutionContributor, string, session.Session) error {
	a.calls++
	return identity.ForbiddenError{}
}

func passkeyRotationComposition(t *testing.T, reader *session.SessionService, profile PasskeyAdmissionConfig) (*database.Pool, RotationExecutorConfig) {
	t.Helper()
	pool, err := database.Connect(t.Context(), database.Config{DSN: "postgres://127.0.0.1:1/identity_test?sslmode=disable", StartupPolicy: database.StartupLazy, MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	config := RotationExecutorConfig{Sessions: reader, Execution: IssueExecutorConfig{Repository: Config{Schema: "session_store", MaximumDuration: time.Second}, Profile: IssueAdmissionConfig{GlobalAuthorityID: profile.GlobalAuthorityID, PolicyNamespace: profile.PolicyNamespace, Audience: profile.Audience, AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}, Coordinator: kernel.CoordinatorConfig{MaximumDuration: time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}}, Authorization: issueDecision(func(_ context.Context, caller authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: caller.PolicyRevision}, nil
	}), Clock: clock.System{}, PolicyID: "rotation-policy", PolicyVersion: 1, AuditRetentionVersion: 1}}
	return pool, config
}

func TestPasskeyRotationRequiresExplicitMatchingNativeAuthority(t *testing.T) {
	_, reader, profile, _ := passkeyRotationFixture(t)
	pool, config := passkeyRotationComposition(t, reader, profile)
	owner := &passkeyRotationAuthority{}
	executor, err := NewPasskeyRotationExecutor(pool, config, PasskeySessionAdmission{Profile: profile, Authority: owner})
	if err != nil || executor == nil || executor.sessions != reader || executor.owned.native.rotationPasskey == nil || executor.owned.native.rotationPasskey.profile != profile || executor.owned.native.rotationPasskey.authority != owner || owner.calls != 0 {
		t.Fatal("native passkey composition changed reader, profile or borrowed authority", err)
	}
	for _, mode := range []string{"zero", "deployment", "namespace", "audience", "missing-rp", "invalid-rp", "missing-owner", "typed-nil-owner"} {
		t.Run(mode, func(t *testing.T) {
			selected := PasskeySessionAdmission{Profile: profile, Authority: owner}
			switch mode {
			case "zero":
				selected = PasskeySessionAdmission{}
			case "deployment":
				selected.Profile.GlobalAuthorityID = "other-deployment"
			case "namespace":
				selected.Profile.PolicyNamespace = "other-users"
			case "audience":
				selected.Profile.Audience = "other-service"
			case "missing-rp":
				selected.Profile.RPNamespace = ""
			case "invalid-rp":
				selected.Profile.RPNamespace = "contains space"
			case "missing-owner":
				selected.Authority = nil
			case "typed-nil-owner":
				var absent *passkeyRotationAuthority
				selected.Authority = absent
			}
			if got, err := NewPasskeyRotationExecutor(pool, config, selected); got != nil || !errors.Is(err, session.ErrInvalidInput) {
				t.Fatal("unmatched or missing native passkey authority admitted", err)
			}
		})
	}
}

func TestPasskeyRotationAdmissionPreservesOriginalUVAndAuthority(t *testing.T) {
	request, reader, profile, plan := passkeyRotationFixture(t)
	pool, config := passkeyRotationComposition(t, reader, profile)
	executor, err := NewPasskeyRotationExecutor(pool, config, PasskeySessionAdmission{Profile: profile, Authority: &passkeyRotationAuthority{}})
	if err != nil {
		t.Fatal(err)
	}
	repository := executor.owned.native
	command, _ := request.Command()
	rotation, _ := command.Rotation()
	source, _ := rotation.Source.Bindings()
	admission, err := repository.rotationRecordAdmission(rotation.Source, rotation.Binding)
	if err != nil || admission.credential == nil || admission.identifier != nil || admission.credential.Credential.Kind != identity.CredentialPasskey || admission.credential.Credential.Owner != "passkey" || admission.credential.Credential.ID != identity.CredentialID(source.Authentication.CredentialID) || admission.credential.Credential.Version != source.Authentication.CredentialVersion {
		t.Fatal("original passkey credential or native authority changed", err)
	}
	mapped, err := MapRotationRequest(request)
	if err != nil || repository.ValidateFeatureCommand(mapped, plan) != nil {
		t.Fatal("exact native passkey rotation plan denied", err)
	}
	actual, until, transport, err := nativeRotationIntent(mapped)
	r, _ := actual.Rotation()
	next, _ := r.Successor.Bindings()
	before, _ := source.Authority.Bindings()
	after, _ := next.Authority.Bindings()
	before.Session.Version++
	if err != nil || !until.Equal(request.ValidUntil()) || transport != session.CredentialCookie || source.Authentication != next.Authentication || source.Remember != next.Remember || !source.IssuedAt.Equal(next.IssuedAt) || before != after || source.Authentication.Proof.Assurance != auth.AssurancePhishingResistant {
		t.Fatal("rotation renewed proof, original validity or owner epochs", err)
	}
	unselected := *repository
	unselected.rotationPasskey = nil
	if _, err := unselected.rotationRecordAdmission(rotation.Source, rotation.Binding); err == nil {
		t.Fatal("default password profile silently admitted passkey rotation")
	}
	organizationSpec := source
	organizationVector, _ := source.Authority.Bindings()
	organizationVector.ActiveOrganizationID = "organization-a"
	organizationVector.Organization = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "organization:tenant-a:organization-a", Version: 1}}
	organizationSpec.Authority, err = session.NewAuthoritySnapshot(organizationVector)
	if err != nil {
		t.Fatal(err)
	}
	organization, err := session.NewSession(organizationSpec)
	if err != nil {
		t.Fatal(err)
	}
	completed, _, _ := passkeyMFASessionFixture(t)
	for _, other := range []session.Session{organization, completed, otpRecordFixture(t, true), magicLinkRecordFixture(t, true)} {
		spec, _ := other.Bindings()
		binding := rotation.Binding
		binding.TenantID, binding.UserID, binding.ActorID, binding.RecordID = spec.TenantID, spec.UserID, identity.ActorID(spec.UserID), spec.SessionID
		if _, err := repository.rotationRecordAdmission(other, binding); err == nil {
			t.Fatal("passkey rotation borrowed an uncomposed method, organization or factor")
		}
	}
}

func TestPasskeyRotationFinalCheckRequiresRegisteredOriginalWork(t *testing.T) {
	request, reader, profile, _ := passkeyRotationFixture(t)
	pool, config := passkeyRotationComposition(t, reader, profile)
	owner := &passkeyRotationAuthority{}
	executor, err := NewPasskeyRotationExecutor(pool, config, PasskeySessionAdmission{Profile: profile, Authority: owner})
	if err != nil {
		t.Fatal(err)
	}
	final, ok := any(executor.owned.native).(kernel.FeatureCommitContributor)
	if !ok {
		t.Fatal("native passkey rotation has no exact final commit callback")
	}
	mapped, err := MapRotationRequest(request)
	if err != nil {
		t.Fatal(err)
	}
	if err := final.CheckFeatureCommit(t.Context(), kernel.Work{}, mapped); err == nil || owner.calls != 0 {
		t.Fatal("unregistered Work reached the passkey authority or final commitment", err)
	}
	unselected := *executor.owned.native
	unselected.rotationPasskey = nil
	if err := unselected.CheckFeatureCommit(t.Context(), kernel.Work{}, mapped); err != nil || owner.calls != 0 {
		t.Fatal("unselected default repository changed its final-check behavior", err)
	}
	revocation, err := session.NewRevokeFamilyCommand(revokeBinding(), 7)
	if err != nil {
		t.Fatal(err)
	}
	otherOperation, err := MapCommand(revocation)
	if err != nil {
		t.Fatal(err)
	}
	if err := final.CheckFeatureCommit(t.Context(), kernel.Work{}, otherOperation); err != nil || owner.calls != 0 {
		t.Fatal("passkey final callback changed another native operation", err)
	}
	for _, other := range []session.RotationRequest{rotationMappingFixture(t), mustMagicLinkRotationRequest(t), mustOTPRotationRequest(t)} {
		command, err := MapRotationRequest(other)
		if err != nil {
			t.Fatal(err)
		}
		if err := final.CheckFeatureCommit(t.Context(), kernel.Work{}, command); err != nil || owner.calls != 0 {
			t.Fatal("passkey final callback changed another rotation profile", err)
		}
	}
}

func mustMagicLinkRotationRequest(t *testing.T) session.RotationRequest {
	t.Helper()
	request, _, _ := magicLinkRotationFixture(t)
	return request
}

func mustOTPRotationRequest(t *testing.T) session.RotationRequest {
	t.Helper()
	request, _, _ := otpRotationFixture(t)
	return request
}
