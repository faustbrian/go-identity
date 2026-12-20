package postgres

import (
	"context"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
)

type domainChallengePreparationProbe struct {
	domainChallengeOwner
	check func(context.Context, Work, identity.Command) error
}

func (p *domainChallengePreparationProbe) AdmitFeaturePreparation(ctx context.Context, w Work, command identity.Command) error {
	return p.check(ctx, w, command)
}

func TestSSODomainChallengePreparationRequiresOriginalRegisteredInvocation(t *testing.T) {
	for _, name := range []string{"exact", "copied command", "missing owner", "same descriptor wrong instance", "reconstructed command", "changed session", "changed intent", "missing command", "missing plan", "foreign registry", "registered different instance", "detached invocation", "apply", "commit", "wrong subject", "wrong lifecycle", "cancelled", "nil context"} {
		t.Run(name, func(t *testing.T) {
			spec, intent := domainChallengeCommandFixture(t)
			command, err := identity.NewFeatureSessionCommand(spec, authentication.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
			if err != nil {
				t.Fatal(err)
			}
			owner := &domainChallengePreparationProbe{domainChallengeOwner: domainChallengeOwner{scopeFeatureParticipant{operations: []identity.FeatureOperation{spec.Operation}}}}
			registry, err := NewContributorRegistry([]Contributor{owner})
			if err != nil {
				t.Fatal(err)
			}
			registration := &FeatureRegistration{Operation: spec.Operation, Contributor: owner.Descriptor()}
			life := SSODomainChallengeLifecycle(intent.Generation)
			plan := &admittedKernelPlan{registry: registry.state, binding: spec.Binding, feature: registration, lifecycle: &life, subjectType: "sso_domain_challenge"}
			w := Work{state: &workState{ctx: t.Context(), registry: registry.state, binding: spec.Binding, feature: registration, lifecycle: &workLifecycle{plan: life}, subjectType: "sso_domain_challenge"}}
			owner.check = func(ctx context.Context, borrowed Work, original identity.Command) error {
				candidate, selected := original, FeatureExecutionContributor(owner)
				switch name {
				case "copied command":
					candidate = command
				case "missing owner":
					selected = nil
				case "same descriptor wrong instance":
					selected = &domainChallengePreparationProbe{domainChallengeOwner: owner.domainChallengeOwner}
				case "reconstructed command":
					candidate, err = identity.NewFeatureSessionCommand(spec, authentication.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
				case "changed session":
					candidate, err = identity.NewFeatureSessionCommand(spec, authentication.NewBearerCredential("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA"))
				case "changed intent":
					intent.OwnershipVersion++
				case "missing command":
					borrowed.state.featurePreparationCommand = nil
				case "missing plan":
					borrowed.state.featurePreparationPlan = nil
				case "foreign registry":
					borrowed.state.registry = &contributorRegistryState{}
				case "registered different instance":
					foreign := &domainChallengePreparationProbe{domainChallengeOwner: owner.domainChallengeOwner}
					otherRegistry, registryErr := NewContributorRegistry([]Contributor{foreign})
					if registryErr != nil {
						t.Fatal(registryErr)
					}
					borrowed.state.registry, plan.registry = otherRegistry.state, otherRegistry.state
				case "detached invocation":
					borrowed.state.featureInvocation = nil
				case "apply":
					borrowed.state.featureApplying = true
				case "commit":
					borrowed.state.featureCommitting = true
				case "wrong subject":
					borrowed.state.subjectType = "organization"
				case "wrong lifecycle":
					borrowed.state.lifecycle.plan.AfterVersion++
				case "cancelled":
					var cancel context.CancelFunc
					ctx, cancel = context.WithCancel(ctx)
					cancel()
				case "nil context":
					ctx = nil
				}
				if err != nil {
					t.Fatal(err)
				}
				return borrowed.RequireSSODomainChallengePreparationCommand(ctx, selected, candidate, intent)
			}
			err = (&Coordinator{registry: registry}).invokeFeatureInputAdmission(t.Context(), w, command, plan)
			allowed := name == "exact" || name == "copied command"
			if (err == nil) != allowed {
				t.Fatalf("preparation admission allowed=%v: %v", allowed, err)
			}
			if w.state.sqlStarted {
				t.Fatal("local custody guard performed SQL")
			}
			if !allowed && w.usable() == nil {
				t.Fatal("denied admission did not poison Work")
			}
			if w.state.featureInvocation != nil || w.state.featurePreparationPlan != nil || w.state.featurePreparationCommand != nil {
				t.Fatal("returned invocation retained admission custody")
			}
		})
	}
}

func TestSSODomainChallengePreparationDoesNotGrantFinalAuthority(t *testing.T) {
	spec, intent := domainChallengeCommandFixture(t)
	command, err := identity.NewFeatureSessionCommand(spec, authentication.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	if err != nil {
		t.Fatal(err)
	}
	owner := &domainChallengePreparationProbe{domainChallengeOwner: domainChallengeOwner{scopeFeatureParticipant{operations: []identity.FeatureOperation{spec.Operation}}}}
	registry, err := NewContributorRegistry([]Contributor{owner})
	if err != nil {
		t.Fatal(err)
	}
	registration := &FeatureRegistration{Operation: spec.Operation, Contributor: owner.Descriptor()}
	life := SSODomainChallengeLifecycle(intent.Generation)
	plan := &admittedKernelPlan{registry: registry.state, binding: spec.Binding, feature: registration, lifecycle: &life, subjectType: "sso_domain_challenge"}
	w := Work{state: &workState{ctx: t.Context(), registry: registry.state, binding: spec.Binding, feature: registration, lifecycle: &workLifecycle{plan: life}, subjectType: "sso_domain_challenge"}}
	owner.check = func(ctx context.Context, borrowed Work, original identity.Command) error {
		if err := borrowed.RequireSSODomainChallengePreparationCommand(ctx, owner, original, intent); err != nil {
			return err
		}
		if _, _, _, err := borrowed.FeatureCommandIdentity(owner); err == nil {
			t.Fatal("admission acquired reservation identity")
		}
		return borrowed.RequireSSODomainChallenge(ctx, owner, original, intent)
	}
	if err := (&Coordinator{registry: registry}).invokeFeatureInputAdmission(t.Context(), w, command, plan); err == nil {
		t.Fatal("admission acquired Apply/final authority")
	}
	if err := (Work{}).RequireSSODomainChallengePreparationCommand(t.Context(), owner, command, intent); err == nil {
		t.Fatal("zero Work admitted preparation")
	}
}
