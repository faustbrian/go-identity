package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

type lastMethodPrimary func(context.Context, session.SessionLookup) (session.SessionObservation, error)

func (read lastMethodPrimary) ObserveSession(ctx context.Context, lookup session.SessionLookup) (session.SessionObservation, error) {
	return read(ctx, lookup)
}

func TestLastLoginMethodPreferenceAdmissionProtectsEveryAction(t *testing.T) {
	for _, kind := range []session.LastLoginMethodPreferenceKind{session.LastLoginMethodOptIn, session.LastLoginMethodWithdraw, session.LastLoginMethodClear} {
		operation, _ := kind.Operation()
		t.Run(operation.OperationID, func(t *testing.T) {
			for _, mode := range []string{"nil", "absent", "csrf-missing", "csrf-wrong", "csrf-key", "policy-denied", "policy-revision", "policy-expired", "denied", "cancelled", "expired", "backward", "panic"} {
				t.Run(mode, func(t *testing.T) {
					base, _ := testSession(t).Bindings()
					clock := &issueTestClock{now: base.IssuedAt.Add(time.Second)}
					started := clock.now
					digestKey, err := session.NewDigestKey(1, make([]byte, 32))
					if err != nil {
						t.Fatal(err)
					}
					token, err := session.NewToken(32)
					if err != nil {
						t.Fatal(err)
					}
					base.Lookup, err = token.Digest(digestKey, string(base.TenantID))
					if err != nil {
						t.Fatal(err)
					}
					record, err := session.NewSession(base)
					if err != nil {
						t.Fatal(err)
					}
					record, proof, csrfKey := csrfAdmissionFixture(t, record)
					credential, err := session.NewCredential(session.CredentialCookie, token)
					if err != nil {
						t.Fatal(err)
					}
					originalUntil := started.Add(20*time.Second - time.Millisecond)
					reads, policies, admissions := 0, 0, 0
					primary, err := session.NewSessionService(lastMethodPrimary(func(context.Context, session.SessionLookup) (session.SessionObservation, error) {
						reads++
						return session.SessionObservation{Session: record, Current: base.Authority, Active: mode != "absent", ReadStartedAt: started, ValidUntil: started.Add(20 * time.Second)}, nil
					}), session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: base.Audience, Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{digestKey}})
					if err != nil {
						t.Fatal(err)
					}
					requestDeadline := time.Now().Add(time.Second)
					ctx, cancel := context.WithDeadline(t.Context(), requestDeadline)
					defer cancel()
					var policyContext context.Context
					policy := issueDecision(func(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
						policies++
						policyContext = ctx
						r := dc.Request
						if r.Subject.ID != authorization.SubjectID(base.UserID) || r.Subject.Kind != authorization.SubjectUser || r.Tenant != authorization.TenantID(base.TenantID) || r.Resource.ID != authorization.ResourceID(base.UserID) || r.Action != authorization.Action(operation.OperationID) || dc.PolicyRevision != 9 {
							t.Fatal("preference policy lost exact verified self/action")
						}
						switch mode {
						case "policy-denied":
							return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
						case "policy-revision":
							return authorization.Decision{Outcome: authorization.Allow, Revision: 10}, nil
						case "policy-expired":
							clock.now = originalUntil
						}
						return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
					})
					privacy, err := session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{Namespace: "native-preferences", NoticeVersion: "notice-v1", Methods: []session.LoginMethodID{"password"}, Retention: time.Hour})
					if err != nil {
						t.Fatal(err)
					}
					command := &LastLoginMethodPreferenceCommand{executor: &LastLoginMethodPreferenceExecutor{sessions: primary, keys: []session.CSRFKey{csrfKey}, execution: IssueExecutorConfig{Clock: clock, Authorization: policy, PolicyID: "self", PolicyVersion: 9, Coordinator: kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second}}}, policy: privacy, keys: &kernel.Coordinator{}}
					key, err := identity.NewIdempotencyKey([]byte("preference-admission"))
					if err != nil {
						t.Fatal(err)
					}
					req := LastLoginMethodPreferenceCommandRequest{Source: session.GetRequest{TenantID: base.TenantID, Credential: credential}, Proof: proof, RequestKey: key, Kind: kind}
					switch mode {
					case "csrf-missing":
						req.Proof = session.CSRFToken{}
					case "csrf-wrong":
						req.Proof, err = session.NewCSRFToken()
						if err != nil {
							t.Fatal(err)
						}
					case "csrf-key":
						command.executor.keys = nil
					}
					denied := errors.New("quota denied")
					admit := func(ctx context.Context, user identity.UserID) error {
						admissions++
						deadline, bounded := ctx.Deadline()
						if user == "" || user != base.UserID || reads != 1 || policies != 1 || !bounded || !deadline.Equal(requestDeadline) || ctx != policyContext || ctx.Err() != nil {
							t.Fatal("quota lacked exact verified self, current action/CSRF policy or bounded context")
						}
						switch mode {
						case "denied":
							return denied
						case "cancelled":
							cancel()
						case "expired":
							clock.now = originalUntil
						case "backward":
							clock.now = started.Add(-time.Nanosecond)
						case "panic":
							panic("private callback detail")
						}
						return nil
					}
					if mode == "nil" {
						admit = nil
					}
					out, err := command.PreferenceWithAdmission(ctx, req, admit)
					if err == nil || out.Outcome != identity.CommitOutcomeInvalid || out.Binding.CommandID != "" || reads > 1 || admissions > 1 {
						t.Fatal("failed admission reached request history or returned an outcome", err)
					}
					wantAdmission := mode == "denied" || mode == "cancelled" || mode == "expired" || mode == "backward" || mode == "panic"
					if (admissions == 1) != wantAdmission {
						t.Fatal("quota ran before current self/action/CSRF policy")
					}
					var cancelled identity.CancelledError
					switch mode {
					case "denied":
						if !errors.Is(err, denied) {
							t.Fatal("quota denial was not preserved", err)
						}
					case "cancelled":
						if !errors.As(err, &cancelled) {
							t.Fatal("cancelled admission was not classified", err)
						}
					case "expired", "backward", "policy-expired":
						if !errors.Is(err, session.ErrUnauthenticated) {
							t.Fatal("invalid original time was not denied", err)
						}
					case "nil":
						if !errors.Is(err, session.ErrInvalidInput) || reads != 0 {
							t.Fatal("nil callback started authentication", err)
						}
					case "panic":
						if !errors.Is(err, session.ErrUnavailable) {
							t.Fatal("callback panic was not contained", err)
						}
					}
				})
			}
		})
	}
}

func TestLastLoginMethodPreferenceRequestIntentBindsExactSelfAndPrivacy(t *testing.T) {
	source := session.SessionSpec{TenantID: "tenant-a", UserID: "user-a", SessionID: "session-a", FamilyID: "family-a", Audience: "browser", Version: 1, FamilyVersion: 1,
		Lookup: session.TokenDigest{KeyVersion: 1, Sum: [32]byte{0x35}}}
	privacy := session.LastLoginMethodPolicyBinding{Namespace: "display", NoticeVersion: "notice-v1", Retention: time.Hour}
	binding := identity.CommandBinding{PolicyID: "self", PolicyVersion: 1}
	project := func(kind session.LastLoginMethodPreferenceKind, spec session.SessionSpec, policy session.LastLoginMethodPolicyBinding, command identity.CommandBinding) []identity.FeatureField {
		t.Helper()
		intent, err := lastLoginPreferenceRequestIntent(kind, spec, policy, command)
		if err != nil {
			t.Fatal(err)
		}
		fields, valid := intent.Fields()
		if !valid {
			t.Fatal("invalid canonical intent")
		}
		return fields
	}
	want := project(session.LastLoginMethodOptIn, source, privacy, binding)
	binding.CommandID, binding.CorrelationID = "generated-command", "ephemeral-correlation"
	if got := project(session.LastLoginMethodOptIn, source, privacy, binding); !reflect.DeepEqual(got, want) {
		t.Fatal("generated command identity changed the original request intent")
	}
	for _, kind := range []session.LastLoginMethodPreferenceKind{session.LastLoginMethodWithdraw, session.LastLoginMethodClear} {
		if reflect.DeepEqual(project(kind, source, privacy, binding), want) {
			t.Fatal("different preference action matched original intent")
		}
	}
	for _, mutate := range []func(*session.SessionSpec){
		func(s *session.SessionSpec) { s.TenantID = "tenant-b" },
		func(s *session.SessionSpec) { s.UserID = "user-b" },
		func(s *session.SessionSpec) { s.SessionID = "session-b" },
		func(s *session.SessionSpec) { s.FamilyID = "family-b" },
		func(s *session.SessionSpec) { s.Audience = "other-browser" },
		func(s *session.SessionSpec) { s.Version++ },
		func(s *session.SessionSpec) { s.FamilyVersion++ },
		func(s *session.SessionSpec) { s.Lookup.KeyVersion++ },
		func(s *session.SessionSpec) { s.Lookup.Sum[0]++ },
	} {
		changed := source
		mutate(&changed)
		if reflect.DeepEqual(project(session.LastLoginMethodOptIn, changed, privacy, binding), want) {
			t.Fatal("changed authenticated source matched original intent")
		}
	}
	for _, mutate := range []func(*session.LastLoginMethodPolicyBinding){
		func(p *session.LastLoginMethodPolicyBinding) { p.Namespace = "other-display" },
		func(p *session.LastLoginMethodPolicyBinding) { p.NoticeVersion = "notice-v2" },
		func(p *session.LastLoginMethodPolicyBinding) { p.Retention += time.Second },
	} {
		changed := privacy
		mutate(&changed)
		if reflect.DeepEqual(project(session.LastLoginMethodOptIn, source, changed, binding), want) {
			t.Fatal("changed selected privacy policy matched original intent")
		}
	}
	for _, mutate := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.PolicyID = "other-policy" },
		func(b *identity.CommandBinding) { b.PolicyVersion++ },
	} {
		changed := binding
		mutate(&changed)
		if reflect.DeepEqual(project(session.LastLoginMethodOptIn, source, privacy, changed), want) {
			t.Fatal("changed authorization policy matched original intent")
		}
	}
	if _, err := lastLoginPreferenceRequestIntent(0, source, privacy, binding); err == nil {
		t.Fatal("unknown action produced a request intent")
	}
}

func TestLastLoginMethodPreferenceCommandRejectsUnconfiguredCustody(t *testing.T) {
	if command, err := NewLastLoginMethodPreferenceCommand(nil, LastLoginMethodPreferenceCommandConfig{}); err == nil || command != nil {
		t.Fatal("unconfigured native command accepted")
	}
	for _, command := range []*LastLoginMethodPreferenceCommand{nil, {}} {
		for _, ctx := range []context.Context{nil, context.Background()} {
			result, err := command.Preference(ctx, LastLoginMethodPreferenceCommandRequest{})
			if !errors.Is(err, session.ErrInvalidInput) || result.Outcome != identity.CommitOutcomeInvalid {
				t.Fatal("unconfigured request acquired an outcome", result.Outcome, err)
			}
		}
	}
}

func TestLastLoginMethodPreferenceCommandRedactsCustody(t *testing.T) {
	key, err := identity.NewIdempotencyKey([]byte("preference-secret-request-key"))
	if err != nil {
		t.Fatal(err)
	}
	request := LastLoginMethodPreferenceCommandRequest{Source: session.GetRequest{TenantID: "private-tenant"}, RequestKey: key, Kind: session.LastLoginMethodOptIn}
	for _, value := range []any{request, LastLoginMethodPreferenceCommandConfig{}, LastLoginMethodPreferenceCommand{}} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			got := fmt.Sprintf(format, value)
			if !strings.Contains(got, "redacted") || strings.Contains(got, "private-tenant") || strings.Contains(got, "preference-secret-request-key") {
				t.Fatal("native request diagnostics exposed custody")
			}
		}
		if _, err := json.Marshal(value); !errors.Is(err, session.ErrSecretSerialization) {
			t.Fatal("native request allowed implicit persistence", err)
		}
	}
}
