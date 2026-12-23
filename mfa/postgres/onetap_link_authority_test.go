package mfapostgres

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func oneTapLinkFactorFixture(t *testing.T, callback bool) (identity.FeatureCommandSpec, kernel.FeatureRegistration, kernel.LifecyclePlan) {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	flow, err := identity.NewPreAuthTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	op, owner := kernel.OneTapLinkStartOperation(), oneTapLinkStartFactorOwner
	life := kernel.LifecyclePlan{EventType: "session.preauth-issued.v1", AfterVersion: 1}
	correlation := string(id)
	if callback {
		start, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		op, owner, correlation = kernel.OneTapLinkCallbackOperation(), oneTapLinkCallbackFactorOwner, string(start)
		life = kernel.LifecyclePlan{EventType: "social_provider.account_linked.v1", BeforeVersion: 1, AfterVersion: 2}
	}
	spec := identity.FeatureCommandSpec{Operation: op, Binding: identity.CommandBinding{
		CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: authorization.SubjectUser,
		RecordID: string(flow), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1,
		PolicyID: "link", PolicyVersion: 1, CorrelationID: correlation,
	}, Fields: []identity.FeatureField{{Name: "flow", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(flow)}}}}
	return spec, kernel.FeatureRegistration{Contributor: owner, Operation: op}, life
}

func oneTapLinkFactorCommand(t *testing.T, spec identity.FeatureCommandSpec) identity.Command {
	t.Helper()
	command, err := identity.NewFeatureSessionCommand(spec, bearerauth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32))))
	if err != nil {
		t.Fatal(err)
	}
	return command
}

func TestOneTapLinkFactorAuthorityRequiresOriginalInvocation(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		if state, err := ReadOneTapLinkFactors(ctx, nil, "tenant-a", "user-a", time.Second); err == nil || state.Version() != 0 {
			t.Fatal("missing primary inferred known-empty factors")
		}
		for _, require := range []func(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command, uint64) error{
			func(ctx context.Context, w kernel.Work, o kernel.FeatureExecutionContributor, c identity.Command, v uint64) error {
				_, err := RequireOneTapLinkStartFactors(ctx, w, o, c, v)
				return err
			},
			func(ctx context.Context, w kernel.Work, o kernel.FeatureExecutionContributor, c identity.Command, v uint64) error {
				_, err := RequireOneTapExplicitLinkFactors(ctx, w, o, c, v)
				return err
			},
		} {
			if require(ctx, kernel.Work{}, nil, identity.Command{}, 1) == nil {
				t.Fatal("unowned invocation supplied factor authority")
			}
		}
	}
}

func TestOneTapLinkFactorScopeIsExact(t *testing.T) {
	for _, callback := range []bool{false, true} {
		name := "start"
		if callback {
			name = "callback"
		}
		t.Run(name, func(t *testing.T) {
			spec, registration, life := oneTapLinkFactorFixture(t, callback)
			command := oneTapLinkFactorCommand(t, spec)
			if err := oneTapLinkFactorScope(command, spec.Binding, registration, life, callback); err != nil {
				t.Fatal("exact signed-in link scope denied", err)
			}
			if err := oneTapLinkFactorScope(command, spec.Binding, registration, life, !callback); err == nil {
				t.Fatal("the other One Tap link phase borrowed this scope")
			}
			plain, err := identity.NewFeatureCommand(spec)
			if err != nil {
				t.Fatal(err)
			}
			if err := oneTapLinkFactorScope(plain, spec.Binding, registration, life, callback); err == nil {
				t.Fatal("command without original session custody admitted")
			}
			cookie := bearerauth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
			if preauth, err := identity.NewFeaturePreAuthCommand(spec, cookie); err == nil && oneTapLinkFactorScope(preauth, spec.Binding, registration, life, callback) == nil {
				t.Fatal("anonymous browser custody substituted for the signed-in session")
			}
			code, err := auth.NewOneTimeCode("123456")
			if err != nil {
				t.Fatal(err)
			}
			if coded, err := identity.NewFeatureOneTimeCodeSessionCommand(spec, code, cookie); err == nil && oneTapLinkFactorScope(coded, spec.Binding, registration, life, callback) == nil {
				t.Fatal("code-bearing session command borrowed the code-free link scope")
			}
			recovery, err := auth.NewRecoveryCode("synthetic-recovery-code")
			if err != nil {
				t.Fatal(err)
			}
			if recovered, err := identity.NewFeatureRecoveryCodePreAuthCommand(spec, recovery, cookie); err != nil || oneTapLinkFactorScope(recovered, spec.Binding, registration, life, callback) == nil {
				t.Fatal("a recovery-code command borrowed the link scope", err)
			}
			foreign := registration
			foreign.Operation = kernel.OneTapStartOperation()
			if callback {
				foreign.Operation = kernel.OneTapCallbackOperation()
			}
			if err := oneTapLinkFactorScope(command, spec.Binding, foreign, life, callback); err == nil {
				t.Fatal("a registration for another operation admitted the link command")
			}
			changed := spec.Binding
			changed.RecordID = "other-flow"
			if err := oneTapLinkFactorScope(command, changed, registration, life, callback); err == nil {
				t.Fatal("substituted original binding admitted")
			}
			for name, mutate := range map[string]func(*identity.FeatureCommandSpec, *kernel.FeatureRegistration, *kernel.LifecyclePlan){
				"other-actor": func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					s.Binding.ActorID = "other-user"
				},
				"service-actor": func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					s.Binding.ActorKind = authorization.SubjectServiceAccount
				},
				"anonymous": func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					s.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
					s.Binding.UserID, s.Binding.AnonymousFlowID = "", "anonymous"
				},
				"signin-schema": func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					s.Operation.SchemaID = "oauth-onetap-start-v1"
					s.Binding.SchemaID = s.Operation.SchemaID
				},
				"schema-version": func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					s.Operation.SchemaVersion, s.Binding.SchemaVersion = 2, 2
				},
				"operation-owner": func(s *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					s.Operation.Owner = "identity/oauth"
				},
				"owner": func(_ *identity.FeatureCommandSpec, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					f.Contributor.Owner = "sso/postgres"
				},
				"contract": func(_ *identity.FeatureCommandSpec, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					f.Contributor.ContractID += ".alias"
				},
				"owner-version": func(_ *identity.FeatureCommandSpec, f *kernel.FeatureRegistration, _ *kernel.LifecyclePlan) {
					f.Contributor.Version = 2
				},
				"event": func(_ *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					l.EventType = "session.created.v1"
				},
				"event-index": func(_ *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					l.EventIndex = 1
				},
				"before-version": func(_ *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					l.BeforeVersion++
				},
				"after-version": func(_ *identity.FeatureCommandSpec, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan) {
					l.AfterVersion++
				},
			} {
				t.Run(name, func(t *testing.T) {
					s, f, l := oneTapLinkFactorFixture(t, callback)
					mutate(&s, &f, &l)
					f.Operation = s.Operation
					if err := oneTapLinkFactorScope(oneTapLinkFactorCommand(t, s), s.Binding, f, l, callback); err == nil {
						t.Fatal("foreign scope admitted")
					}
				})
			}
		})
	}
}
