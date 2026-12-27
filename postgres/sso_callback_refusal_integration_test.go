//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// This trusted native fixture isolates the actual preparation cutover and
// transaction. It does not establish provider authentication or session safety.
type ssoCallbackRefusalPhase struct {
	*enterpriseSigninPreparation
	pool                                                   *database.Pool
	command                                                identity.Command
	plan                                                   CommandPlan
	protocol, mode                                         string
	prepareCalls, generateCalls, finalRestores, applyCalls int
	restores, cleanups                                     map[string]int
}

func (p *ssoCallbackRefusalPhase) Descriptor() ContributorDescriptor {
	switch p.protocol {
	case "saml":
		return ssoSAMLSigninDescriptor()
	case "saml-idp":
		return ssoSAMLIDPConfirmationDescriptor()
	}
	return p.enterpriseSigninPreparation.Descriptor()
}

func (p *ssoCallbackRefusalPhase) FeatureOperations() []identity.FeatureOperation {
	switch p.protocol {
	case "saml":
		return []identity.FeatureOperation{SSOSAMLSigninOperation()}
	case "saml-idp":
		return []identity.FeatureOperation{SSOSAMLIDPConfirmationOperation()}
	}
	return p.enterpriseSigninPreparation.FeatureOperations()
}

func (p *ssoCallbackRefusalPhase) ValidateSSOSAMLSigninConsumption(command identity.Command, plan CapabilityPlan) error {
	spec, ok := command.Feature()
	if p.protocol != "saml" || !ok || !validEnterpriseSigninBinding(spec.Binding, spec.Operation) || plan.Purpose != ssoSAMLSigninPurpose {
		return invalidWork()
	}
	return nil
}

func (p *ssoCallbackRefusalPhase) ValidateSSOSAMLIDPConfirmationConsumption(command identity.Command, plan CapabilityPlan) error {
	spec, ok := command.SAMLIDPConfirmationFeature()
	if p.protocol != "saml-idp" || !ok || !validSSOSAMLIDPConfirmationBinding(spec.Binding) || plan.Purpose != ssoSAMLIDPConfirmationPurpose || !sameSSOSAMLIDPConfirmationCustody(p.command, command) {
		return invalidWork()
	}
	return nil
}

func (*ssoCallbackRefusalPhase) CheckFeatureCommit(ctx context.Context, _ Work, _ identity.Command) error {
	return ctx.Err()
}

// refusalCommandSpec reads either the pre-auth callback or the paired
// confirmation custody, so each claim's own command shape is exercised.
func refusalCommandSpec(command identity.Command) (identity.FeatureCommandSpec, bool) {
	if spec, ok := command.SAMLIDPConfirmationFeature(); ok {
		return spec, true
	}
	return command.Feature()
}

func (p *ssoCallbackRefusalPhase) AdmitFeaturePreparation(_ context.Context, w Work, _ identity.Command) error {
	_, _, _, err := w.FeatureScope(p)
	return err
}

func (p *ssoCallbackRefusalPhase) PrepareFeatureAdmission(ctx context.Context, _ identity.Command) (FeaturePreparationAdmission, error) {
	p.prepareCalls++
	return ssoCallbackRefusalAdmission{p}, ctx.Err()
}

func (*ssoCallbackRefusalPhase) RestoreFeatureAdmission(context.Context, identity.Command, uint64, []byte) (FeaturePreparationAdmission, error) {
	return nil, invalidPreparation()
}

type ssoCallbackRefusalAdmission struct{ phase *ssoCallbackRefusalPhase }

func (ssoCallbackRefusalAdmission) Check(ctx context.Context) error { return ctx.Err() }

func (a ssoCallbackRefusalAdmission) Generate(ctx context.Context, generation uint64) ([]byte, error) {
	p := a.phase
	p.generateCalls++
	spec, _ := refusalCommandSpec(p.command)
	var state, reservedGeneration string
	if err := p.pool.Raw().QueryRow(ctx, `SELECT state,generation::text FROM public.signin_preparation_state WHERE command_id=$1`, string(spec.Binding.CommandID)).Scan(&state, &reservedGeneration); err != nil || state != "reserved" || reservedGeneration != "1" || generation != 1 {
		return nil, invalidPreparation()
	}
	if p.mode == "generation-error" {
		return nil, identity.UnavailableError{}
	}
	return []byte("synthetic-sealed-enterprise-callback-output"), nil
}

func (p *ssoCallbackRefusalPhase) RestoreSSOOIDCPreparationRefusal(ctx context.Context, command identity.Command, generation uint64, wire []byte) (bool, error) {
	return p.restoreRefusal(ctx, "oidc", command, generation, wire)
}

func (p *ssoCallbackRefusalPhase) RestoreSSOOAuth2PreparationRefusal(ctx context.Context, command identity.Command, generation uint64, wire []byte) (bool, error) {
	return p.restoreRefusal(ctx, "oauth2", command, generation, wire)
}

func (p *ssoCallbackRefusalPhase) RestoreSSOSAMLPreparationRefusal(ctx context.Context, command identity.Command, generation uint64, wire []byte) (bool, error) {
	return p.restoreRefusal(ctx, "saml", command, generation, wire)
}

func (p *ssoCallbackRefusalPhase) RestoreSSOSAMLIDPConfirmationPreparationRefusal(ctx context.Context, command identity.Command, generation uint64, wire []byte) (bool, error) {
	return p.restoreRefusal(ctx, "saml-idp", command, generation, wire)
}

func (p *ssoCallbackRefusalPhase) restoreRefusal(ctx context.Context, protocol string, command identity.Command, generation uint64, wire []byte) (bool, error) {
	p.restores[protocol]++
	spec, ok := refusalCommandSpec(command)
	original, _ := refusalCommandSpec(p.command)
	if protocol != p.protocol || ctx.Err() != nil || !ok || spec.Binding != original.Binding || spec.Operation != original.Operation || generation != 1 || !bytes.Equal(wire, []byte("synthetic-sealed-enterprise-callback-output")) || p.mode == "refusal-auth-error" {
		return false, invalidPreparation()
	}
	return p.mode != "success", nil
}

func (p *ssoCallbackRefusalPhase) CleanupSSOOIDCPreparationRefusal(ctx context.Context, w Work) error {
	return p.cleanupRefusal(ctx, "oidc", w)
}

func (p *ssoCallbackRefusalPhase) CleanupSSOOAuth2PreparationRefusal(ctx context.Context, w Work) error {
	return p.cleanupRefusal(ctx, "oauth2", w)
}

func (p *ssoCallbackRefusalPhase) CleanupSSOSAMLPreparationRefusal(ctx context.Context, w Work) error {
	return p.cleanupRefusal(ctx, "saml", w)
}

func (p *ssoCallbackRefusalPhase) CleanupSSOSAMLIDPConfirmationPreparationRefusal(ctx context.Context, w Work) error {
	return p.cleanupRefusal(ctx, "saml-idp", w)
}

func (p *ssoCallbackRefusalPhase) cleanupRefusal(ctx context.Context, protocol string, w Work) error {
	p.cleanups[protocol]++
	if protocol != p.protocol {
		return invalidWork()
	}
	binding, _, _, err := w.FeatureScope(p)
	if err != nil {
		return err
	}
	if _, err := w.Exec(ctx, `INSERT INTO public.sso_refusal_cleanup(command_id) VALUES($1)`, string(binding.CommandID)); err != nil {
		return err
	}
	if p.mode == "cleanup-error" {
		return identity.UnavailableError{}
	}
	return nil
}

func (p *ssoCallbackRefusalPhase) RestoreFeaturePreparation(context.Context, identity.Command, uint64, []byte) (identity.Command, CommandPlan, error) {
	p.finalRestores++
	return p.command, p.plan, nil
}

func (p *ssoCallbackRefusalPhase) ApplyFeature(ctx context.Context, w Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	consume := map[string]func(FeatureExecutionContributor) (CapabilityReservationBinding, error){
		"oidc": w.SSOOIDCSigninConsumption, "oauth2": w.SSOOAuth2SigninConsumption,
		"saml": w.SSOSAMLSigninConsumption, "saml-idp": w.SSOSAMLIDPConfirmationConsumption,
	}[p.protocol]
	consumed, err := consume(p)
	spec, ok := refusalCommandSpec(command)
	if err != nil || !ok || consumed.Command != spec.Binding || consumed.Generation != 1 {
		return identity.FeatureReceipt{}, invalidWork()
	}
	_, err = w.Exec(ctx, `INSERT INTO public.signin_session_effect(command_id) VALUES($1)`, string(spec.Binding.CommandID))
	return identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: 1, AfterVersion: 2}, err
}

func ssoCallbackRefusalFixture(t *testing.T, protocol, mode string) (context.Context, *Coordinator, *ssoCallbackRefusalPhase, *signinPreparationCapability) {
	t.Helper()
	ctx, pool, repo := newAccountAuthorityStore(t)
	erasure := map[string]string{"oidc": ssoOAuth2CallbackPreparationErasureSQL, "oauth2": ssoOAuth2CallbackPreparationErasureSQL, "saml": ssoSAMLCallbackPreparationErasureSQL, "saml-idp": ssoSAMLIDPConfirmationPreparationErasureSQL}[protocol]
	for _, schema := range []string{preparationSchemaSQL, admissionPreparationSchemaSQL, counterPreparationSchemaSQL, erasure, `CREATE TABLE public.signin_preparation_state(command_id text PRIMARY KEY,fingerprint bytea NOT NULL,generation numeric NOT NULL,state text NOT NULL);
CREATE TABLE public.signin_session_effect(command_id text PRIMARY KEY);
CREATE TABLE public.sso_refusal_cleanup(command_id text PRIMARY KEY);
CREATE TABLE public.identity_test_audits(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE);
CREATE TABLE public.identity_test_lifecycle(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE)`} {
		if _, err := pool.Raw().Exec(ctx, schema); err != nil {
			t.Fatal("install callback refusal fixture", err)
		}
	}
	binding, plan := map[string]func(*testing.T) (identity.CommandBinding, CommandPlan){
		"oidc": ssoOIDCSigninPlanFixture, "oauth2": ssoOAuth2SigninPlanFixture,
		"saml": samlSigninPlanFixture, "saml-idp": samlIDPConfirmationPlanFixture,
	}[protocol](t)
	var command identity.Command
	if protocol == "saml-idp" {
		command = samlIDPConfirmationCommand(t, binding, plan.Feature.Operation)
	} else {
		_, source := signinAccountCommand(t, signinAccountFixture())
		cookie, _ := source.PreAuthCookie()
		var err error
		command, err = identity.NewFeaturePreAuthCommand(identity.FeatureCommandSpec{Binding: binding, Operation: plan.Feature.Operation}, cookie)
		if err != nil {
			t.Fatal("construct original callback", err)
		}
	}
	p := &ssoCallbackRefusalPhase{enterpriseSigninPreparation: &enterpriseSigninPreparation{signinPreparationPhase: &signinPreparationPhase{}, oauth2: protocol == "oauth2"}, pool: pool, command: command, protocol: protocol, mode: mode, restores: map[string]int{}, cleanups: map[string]int{}}
	capability := &signinPreparationCapability{}
	registry, err := NewContributorRegistry([]Contributor{repo, &recoveryAuditPhase{}, &recoveryLifecyclePhase{}, p, capability})
	if err != nil {
		t.Fatal("register original callback owners", err)
	}
	c, err := NewCoordinator(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
	if err != nil {
		t.Fatal(err)
	}
	plan.Contributors = registry.Descriptors()
	plan.Capability.ExpiresAt = time.Now().UTC().Add(4 * time.Minute).Truncate(time.Second)
	plan.Audits[0].BindingDigest = securityAuditScopeDigest(binding, &plan.Feature.Operation, plan.SubjectType, featureAuditTargetID(binding, plan.Feature.Operation), audit.ActorService, "identity-feature-audit-binding-v1")
	p.plan = plan
	return ctx, c, p, capability
}

func TestSSOCallbackPreparationRefusal(t *testing.T) {
	for _, protocol := range []string{"oidc", "oauth2", "saml", "saml-idp"} {
		for _, mode := range []string{"refused", "success", "generation-error", "refusal-auth-error", "cleanup-error", "lost-refusal-commit-ack"} {
			t.Run(protocol+"/"+mode, func(t *testing.T) {
				ctx, c, phase, capability := ssoCallbackRefusalFixture(t, protocol, mode)
				if mode == "lost-refusal-commit-ack" {
					c.preparationCommit = func(ctx context.Context, tx pgx.Tx) error {
						if err := tx.Commit(ctx); err != nil {
							return err
						}
						if phase.cleanups[protocol] != 0 {
							return identity.UnavailableError{}
						}
						return nil
					}
				}
				result, err := c.ExecutePreparedFeature(ctx, phase.command, phase.plan)
				wantState, wantReservation := "pending", "reserved"
				wantAudit, wantCleanup, wantSession, wantLifecycle := 0, 0, 0, 0
				switch mode {
				case "refused":
					if !errors.As(err, new(identity.ForbiddenError)) || result.Outcome != identity.CommitOutcomeNotCommitted {
						t.Fatal("definitive refusal did not settle original preparation", result.Outcome, err)
					}
					wantState, wantReservation, wantAudit, wantCleanup = "aborted", "released", 1, 1
				case "success":
					if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
						t.Fatal("non-refusal output did not reach original Apply", result.Outcome, err)
					}
					wantState, wantReservation, wantAudit, wantSession, wantLifecycle = "committed", "finalized", 1, 1, 1
				default:
					if !errors.As(err, new(identity.UnknownCommitError)) || result.Outcome != identity.CommitOutcomeUnknown {
						t.Fatal("uncertain callback was misclassified as definitive", result.Outcome, err)
					}
					if mode == "lost-refusal-commit-ack" {
						wantState, wantReservation, wantAudit, wantCleanup = "aborted", "released", 1, 1
					}
				}
				spec, _ := refusalCommandSpec(phase.command)
				raw, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
				var state, reservation string
				var output, finalPlan, receipt []byte
				var audits, cleanups, sessions, lifecycle int
				if err := phase.pool.Raw().QueryRow(ctx, `SELECT state,preparation_ciphertext,command_plan,result,(SELECT state FROM public.signin_preparation_state WHERE command_id=$2),(SELECT count(*) FROM public.identity_test_audits),(SELECT count(*) FROM public.sso_refusal_cleanup),(SELECT count(*) FROM public.signin_session_effect),(SELECT count(*) FROM public.identity_test_lifecycle) FROM identity.commands WHERE command_id=$1`, raw, string(spec.Binding.CommandID)).Scan(&state, &output, &finalPlan, &receipt, &reservation, &audits, &cleanups, &sessions, &lifecycle); err != nil {
					t.Fatal("read original callback outcome", err)
				}
				if state != wantState || reservation != wantReservation || audits != wantAudit || cleanups != wantCleanup || sessions != wantSession || lifecycle != wantLifecycle || output != nil {
					t.Fatal("callback refusal escaped atomic custody", state, reservation, audits, cleanups, sessions, lifecycle)
				}
				if mode != "success" && finalPlan != nil || (state == "pending") != (receipt == nil) {
					t.Fatal("refusal attached execution or fabricated a receipt")
				}
				for other := range phase.restores {
					if other != protocol {
						t.Fatal("refusal crossed exact protocol ownership", other)
					}
				}
				for other := range phase.cleanups {
					if other != protocol {
						t.Fatal("refusal cleanup crossed exact protocol ownership", other)
					}
				}
				wantRestores := 1
				if mode == "generation-error" {
					wantRestores = 0
				}
				if phase.restores[protocol] != wantRestores || phase.finalRestores != wantSession || phase.applyCalls != wantSession || capability.reserves != 1 || capability.rebinds != 0 {
					t.Fatal("preparation bypassed refusal dispatch or repeated original state reservation")
				}
				replay, replayErr := c.ExecutePreparedFeature(ctx, phase.command, phase.plan)
				if state == "pending" {
					if replayErr != nil || replay.Outcome != identity.CommitOutcomeInProgress {
						t.Fatal("uncertain callback did not retain original pending custody", replay.Outcome, replayErr)
					}
				} else if state == "aborted" {
					// Legacy replay returns the persisted receipt, not the initial
					// invocation's transient ForbiddenError.
					want := featureOutcome(spec.Binding, &spec.Operation, identity.CommitOutcomeNotCommitted, 0)
					if replayErr != nil || !reflect.DeepEqual(replay, want) {
						t.Fatal("terminal refusal replay lost original denial", replay.Outcome, replayErr)
					}
				} else if replayErr != nil || replay.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("successful original callback replay changed", replay.Outcome, replayErr)
				}
				if phase.prepareCalls != 1 || phase.generateCalls != 1 || phase.restores[protocol] != wantRestores || phase.finalRestores != wantSession || phase.applyCalls != wantSession {
					t.Fatal("replay repeated admission, generation or native dispatch")
				}
			})
		}
	}
}
