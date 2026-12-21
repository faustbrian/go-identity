//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// This controlled domain participant exercises the real password source and
// coordinator's Apply/final Check. It is not a WebAuthn/factor owner and proves
// no challenge, registration, factor activation or MFA session completion.
type securityKeyPrimaryWorkFixture struct {
	primary                               MFAEnableAdmission
	command                               identity.Command
	denyCheck, entered, consumed, checked bool
}

func (*securityKeyPrimaryWorkFixture) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}
func (*securityKeyPrimaryWorkFixture) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{mfaPrimarySecurityKey.operation()}
}
func (p *securityKeyPrimaryWorkFixture) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if c != p.command || plan.Feature == nil || plan.Feature.Operation != mfaPrimarySecurityKey.operation() || plan.Feature.Contributor != p.Descriptor() || plan.Lifecycle == nil || *plan.Lifecycle != (kernel.LifecyclePlan{EventType: "factor.enrollment-created.v1", BeforeVersion: 0, AfterVersion: 1}) {
		return password.ErrPasswordWork
	}
	return nil
}
func (p *securityKeyPrimaryWorkFixture) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	p.entered = true
	if err := p.primary.Consume(ctx, w, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.consumed = true
	return identity.FeatureReceipt{Operation: mfaPrimarySecurityKey.operation(), AfterVersion: 1}, nil
}
func (p *securityKeyPrimaryWorkFixture) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := p.primary.Check(ctx, w, p, c); err != nil {
		return err
	}
	p.checked = true
	if p.denyCheck {
		return identity.ForbiddenError{}
	}
	return nil
}
func (*securityKeyPrimaryWorkFixture) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func TestSecurityKeyPrimaryConsumptionPostgres(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "security-key exact password primary", func(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, signup SignupConfig, keys *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
		testNativePhoneEnrollment(t, ctx, pool, nil, signup, keys, fresh, session.CredentialBearer, "normal", func(c SigninConfig, _ *phone.NumberPolicy, registration password.SignupRequest, user identity.UserID) {
			service, err := NewSigninService(pool, c)
			if err != nil {
				t.Fatal(err)
			}
			request, _, _, _ := nativeSigninFlow(t)
			request.TenantID, request.Caller.Request.Tenant = registration.TenantID, registration.Caller.Request.Tenant
			request.Identifier, request.Password, request.Device = "phone-owner@example.test", registration.Password, "security-key-enrollment"
			request.PreAuthID, err = identity.NewPreAuthTransactionID()
			if err != nil {
				t.Fatal(err)
			}
			testPhoneMFASigninBrowser(t, ctx, pool, c, request, [32]byte{})
			signedIn, err := service.Signin(ctx, request)
			if err != nil || signedIn.State != auth.SignInStateAuthenticated {
				t.Fatal("genuine source signin", err)
			}
			wire, err := signedIn.Issuance.Token.Reveal()
			if err != nil {
				t.Fatal(err)
			}
			target := ReauthenticationTarget{Purpose: "identity.password.verify", Action: securityKeyEnrollmentAction, Audience: "security-key-enrollment"}
			signing, err := NewReauthenticationSigningKey("security-key-primary", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{231}, 32)))
			if err != nil {
				t.Fatal(err)
			}
			id, public := signing.public()
			owner, err := NewReauthenticationService(pool, ReauthenticationConfig{Repository: c.Repository, Verifier: c.Verifier, Session: c.Session, Profile: c.Profile, LookupKeys: []session.DigestKey{c.Issuance.LookupKey}, Risk: c.Risk, Coordinator: c.Coordinator, SigningKey: signing, VerificationKeys: map[string]ed25519.PublicKey{id: public}, Issuer: c.Issuer, Environment: c.Environment, Targets: []ReauthenticationTarget{target}, TTL: time.Minute, IdentifierKey: bytes.Repeat([]byte{232}, 32)})
			if err != nil {
				t.Fatal(err)
			}
			caller := authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Tenant: authorization.TenantID(registration.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)}, Action: securityKeyEnrollmentAction, Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}}}
			proof, err := owner.Verify(ctx, ReauthenticationRequest{TenantID: registration.TenantID, Session: bearerauth.NewBearerCredential(wire), Password: registration.Password, Target: target, Caller: caller, Network: request.Network, Device: request.Device})
			if err != nil || proof.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("actual exact-action signed proof", err)
			}
			primary, err := NewSecurityKeyEnrollmentPrimarySource(owner, MFAEnablePrimaryConfig{Audience: target.Audience, MaximumAge: 2 * time.Minute, PrimaryFreshFor: 10 * time.Minute}, []session.CSRFKey{c.CSRFKey})
			if err != nil {
				t.Fatal(err)
			}
			var originalRecord []byte
			if err = pool.Raw().QueryRow(ctx, `SELECT record FROM identity_password.reauthentication_records WHERE proof_id=$1`, string(proof.Proof.Proof.ID)).Scan(&originalRecord); err != nil {
				t.Fatal(err)
			}
			defer clear(originalRecord)
			base := PhoneReauthenticationMigrationSource{Base: ActionReauthenticationMigrationSource{Base: EmailReauthenticationMigrationSource{}, Version: 70}, Version: 71}
			before, err := base.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			history, err := (SecurityKeyReauthenticationMigrationSource{Base: base, AddVersion: 200, ValidateVersion: 201, CutoverVersion: 202}).Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, stage := range []string{"predecessor", "expanded", "validated", "rollback", "commit", "replay"} {
				if stage == "expanded" || stage == "validated" || stage == "rollback" {
					offset := map[string]int{"expanded": 0, "validated": 1, "rollback": 2}[stage]
					tx, err := pool.Raw().Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					_, err = tx.Exec(ctx, history[len(before)+offset].UpSQL())
					if err != nil {
						_ = tx.Rollback(ctx)
						t.Fatal("staged actual predecessor upgrade", err)
					}
					if err = tx.Commit(ctx); err != nil {
						t.Fatal(err)
					}
				}
				commandID, err := identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				factorID, err := identity.NewCommandID()
				if err != nil {
					t.Fatal(err)
				}
				input := MFAEnablePrimaryRequest{TenantID: registration.TenantID, CommandID: commandID, FactorID: string(factorID), Session: bearerauth.NewBearerCredential(wire), Proof: proof.Proof, Caller: caller, CSRFToken: signedIn.CSRFToken}
				admission, err := primary.Prepare(ctx, input)
				if err != nil {
					t.Fatal("real primary admission", stage, err)
				}
				op := mfaPrimarySecurityKey.operation()
				binding := identity.CommandBinding{CommandID: commandID, TenantID: registration.TenantID, UserID: user, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser, RecordID: string(factorID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "security-key-primary-test", PolicyVersion: 3, CorrelationID: string(commandID)}
				command, err := admission.Command(binding, nil)
				if err != nil {
					t.Fatal(err)
				}
				p := &securityKeyPrimaryWorkFixture{primary: admission, command: command, denyCheck: stage == "rollback"}
				domain, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: time.Second})
				if err != nil {
					t.Fatal(err)
				}
				auditing, err := auditpg.NewIdentityContributor(auditpg.Config{})
				if err != nil {
					t.Fatal(err)
				}
				outbox, err := lifecyclepg.NewContributor()
				if err != nil {
					t.Fatal(err)
				}
				registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, auditing, outbox, p})
				if err != nil {
					t.Fatal(err)
				}
				coordinator, err := kernel.NewCoordinator(pool, registry, c.Coordinator)
				if err != nil {
					t.Fatal(err)
				}
				plan, err := resetServiceAuditDeclaration(binding, op, registry.Descriptors(), "factor", 0, 1, time.Now().UTC())
				if err != nil {
					t.Fatal(err)
				}
				plan.Feature.Contributor, plan.Lifecycle.EventType = p.Descriptor(), "factor.enrollment-created.v1"
				plan, err = coordinator.PrepareCommandPlan(binding, command, plan)
				if err != nil {
					t.Fatal("exact native command declaration", err)
				}
				reservation, result, err := coordinator.ReserveCommand(ctx, binding, command, plan)
				if err != nil || reservation == (kernel.Reservation{}) {
					t.Fatal("exact native reservation", err)
				}
				work, err := coordinator.Begin(ctx, reservation)
				if err != nil {
					t.Fatal(err)
				}
				result, err = coordinator.ApplyFeature(ctx, work, command)
				if err != nil {
					result, err = coordinator.Abort(work, err)
				} else {
					result, err = coordinator.Commit(work, result)
				}
				if stage == "commit" {
					if err != nil || result.Outcome != identity.CommitOutcomeCommitted || !p.consumed || !p.checked {
						t.Fatal("actual exact-action use/final check", err)
					}
				} else if err == nil || result.Outcome == identity.CommitOutcomeCommitted || !p.entered {
					t.Fatal("unsupported/failed/replay consumer committed", stage, err)
				}
				if stage == "rollback" && (!p.consumed || !p.checked) {
					t.Fatal("forced denial did not reach actual consumption/final check", err)
				}
				if stage == "replay" && p.consumed {
					t.Fatal("original proof consumed twice")
				}
				var consumed bool
				var purpose string
				var retained []byte
				if err = pool.Raw().QueryRow(ctx, `SELECT consumed_command_id IS NOT NULL,coalesce(consumed_purpose,''),record FROM identity_password.reauthentication_records WHERE proof_id=$1`, string(proof.Proof.Proof.ID)).Scan(&consumed, &purpose, &retained); err != nil {
					t.Fatal(err)
				}
				wantConsumed := stage == "commit" || stage == "replay"
				if consumed != wantConsumed || !bytes.Equal(retained, originalRecord) || consumed && purpose != securityKeyEnrollmentAction {
					t.Fatal("one-use/rollback changed original signed custody", stage)
				}
				clear(retained)
				t.Log("exact native stage", stage)
			}
		})
	})
}
