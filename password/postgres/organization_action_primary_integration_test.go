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
	identifier "github.com/faustbrian/go-identifier/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// This controlled domain participant proves the actual password owner's
// authenticated one-use lifecycle proof/Work boundary, not organization policy.
// The genuine organization lifecycle consumer separately proves business effects.
type organizationPrimaryWorkFixture struct {
	primary  ActionPrimaryAdmission
	op       identity.FeatureOperation
	command  identity.Command
	rollback bool
	consumed bool
}

func (p *organizationPrimaryWorkFixture) Descriptor() kernel.ContributorDescriptor {
	return actionPrimaryDescriptor(p.op.OperationID)
}
func (p *organizationPrimaryWorkFixture) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.op}
}
func (p *organizationPrimaryWorkFixture) ValidateFeatureCommand(c identity.Command, _ kernel.CommandPlan) error {
	if c != p.command {
		return password.ErrPasswordWork
	}
	return nil
}
func (p *organizationPrimaryWorkFixture) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := p.primary.Consume(ctx, w, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.consumed = true
	if p.rollback {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	return identity.FeatureReceipt{Operation: p.op, AfterVersion: 1}, nil
}
func (p *organizationPrimaryWorkFixture) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	return p.primary.Check(ctx, w, p, c)
}
func (*organizationPrimaryWorkFixture) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func TestNativeOrganizationLifecycleActionPrimary(t *testing.T) {
	testNativeSelfActionPrimary(t, []string{"identity.organization.archive", "identity.organization.restore"}, nativeSelfActionProofHistory())
}

func nativeSelfActionProofHistory() migrations.Source {
	base := PhoneReauthenticationMigrationSource{Base: ActionReauthenticationMigrationSource{Base: EmailReauthenticationMigrationSource{}, Version: 70}, Version: 71}
	return OrganizationLifecycleReauthenticationMigrationSource{Base: base, Version: 120}
}

func TestNativePasskeyEnrollmentActionPrimary(t *testing.T) {
	// Actual signed original proof and atomic use are independent of the
	// protocol/mapping policies exercised by the eventual passkey consumer.
	testNativeSelfActionPrimary(t, []string{"identity.passkey.register-options", "identity.passkey.register-verify"}, PasskeyReauthenticationMigrationSource{Base: nativeSelfActionProofHistory(), Version: 121})
}

func TestNativePasskeyUpdateActionPrimary(t *testing.T) {
	// Upgrade only after both enrollment proofs are genuinely consumed, retaining
	// their complete original rows before exercising the update proof owner.
	base := PasskeyReauthenticationMigrationSource{Base: nativeSelfActionProofHistory(), Version: 121}
	testNativeSelfActionPrimary(t, []string{"identity.passkey.register-options", "identity.passkey.register-verify", "identity.passkey.update"}, base, PasskeyManagementReauthenticationMigrationSource{Base: base, Version: 122})
}

func TestNativePasskeyDeletionActionPrimary(t *testing.T) {
	base := PasskeyManagementReauthenticationMigrationSource{Base: PasskeyReauthenticationMigrationSource{Base: nativeSelfActionProofHistory(), Version: 121}, Version: 122}
	testNativeSelfActionPrimary(t, []string{"identity.passkey.register-options", "identity.passkey.register-verify", "identity.passkey.update", "identity.passkey.delete"}, base, PasskeyDeletionReauthenticationMigrationSource{Base: base, Version: 123})
}

func testNativeSelfActionPrimary(t *testing.T, actions []string, proofHistory migrations.Source, upgrades ...migrations.Source) {
	t.Helper()
	testNativeSigninPhaseIntegration(t, "organization lifecycle password owner", func(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, signup SignupConfig, keys *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
		testNativePhoneEnrollment(t, ctx, pool, nil, signup, keys, fresh, session.CredentialBearer, "normal", func(c SigninConfig, _ *phone.NumberPolicy, registration password.SignupRequest, user identity.UserID) {
			signin, err := NewSigninService(pool, c)
			if err != nil {
				t.Fatal(err)
			}
			r, _, _, _ := nativeSigninFlow(t)
			r.TenantID = registration.TenantID
			r.Caller.Request.Tenant = authorization.TenantID(r.TenantID)
			r.Identifier = identifier.Input(registration.Email)
			r.Password = registration.Password
			r.Device = "organization-lifecycle-browser"
			if err := r.Validate(); err != nil {
				t.Fatal("genuine lifecycle signin input", err)
			}
			r.PreAuthID, _ = identity.NewPreAuthTransactionID()
			at := time.Now().UTC().Truncate(time.Microsecond)
			b := session.PreAuthBinding{ID: r.PreAuthID, Intent: session.PreAuthIntent{TenantID: r.TenantID, Action: "identity.password.signin", Origin: r.Origin, CallbackURL: r.CallbackURL, Nonce: [32]byte{225}, Remember: r.Remember, PolicyID: c.PolicyID, PolicyVersion: 3}, IssuedAt: at, ExpiresAt: at.Add(5 * time.Minute)}
			token, _ := session.ParseToken(r.Cookie.Token())
			digest, err := token.PreAuthDigest(c.FlowKeys[0], b)
			if err != nil {
				t.Fatal(err)
			}
			flow, err := session.NewPreAuthTransaction(session.PreAuthTransactionSpec{Binding: b, Cookie: digest, Version: 1})
			if err != nil || sessionpg.InsertPreAuth(ctx, signinTestTx{pool}, c.Session, flow) != nil {
				t.Fatal("genuine lifecycle browser", err)
			}
			authenticated, err := signin.Signin(ctx, r)
			if err != nil || authenticated.State != auth.SignInStateAuthenticated {
				t.Fatal("genuine lifecycle session", err)
			}
			wire, err := authenticated.Issuance.Token.Reveal()
			if err != nil {
				t.Fatal(err)
			}
			signing, err := NewReauthenticationSigningKey("organization-lifecycle", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{226}, 32)))
			if err != nil {
				t.Fatal(err)
			}
			keyID, public := signing.public()
			suffix, err := proofHistory.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			// The enclosing phone fixture owns its earlier installed history.
			// Apply both explicitly allocated later suffixes in order so passkey
			// consumption upgrades the real organization-capable predecessor.
			for _, step := range suffix {
				if step.Version() >= 120 {
					if _, err = pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
						t.Fatal("native action proof history", err)
					}
				}
			}
			for _, action := range actions {
				t.Run(action, func(t *testing.T) {
					// Install the selected suffix only after real predecessor proofs
					// have been consumed, preserving their populated signed rows.
					if len(upgrades) != 0 && action == actions[len(actions)-1] {
						var before, after []byte
						const snapshot = `SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY proof_id),'[]'::jsonb) FROM identity_password.reauthentication_records r`
						if err := pool.Raw().QueryRow(ctx, snapshot).Scan(&before); err != nil || bytes.Equal(before, []byte("[]")) {
							t.Fatal("populated proof predecessor unavailable", err)
						}
						for _, upgrade := range upgrades {
							history, err := upgrade.Load(ctx)
							if err != nil {
								t.Fatal("management proof history", err)
							}
							for _, step := range history {
								if step.Version() > suffix[len(suffix)-1].Version() {
									if _, err = pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
										t.Fatal("management proof suffix", err)
									}
								}
							}
						}
						if err := pool.Raw().QueryRow(ctx, snapshot).Scan(&after); err != nil || !bytes.Equal(before, after) {
							t.Fatal("proof migration changed retained signed or consumed rows", err)
						}
						clear(before)
						clear(after)
					}
					target := ReauthenticationTarget{Purpose: "identity.password.verify", Action: action, Audience: "organization-lifecycle"}
					owner, err := NewReauthenticationService(pool, ReauthenticationConfig{Repository: c.Repository, Verifier: c.Verifier, Session: c.Session, Profile: c.Profile, LookupKeys: []session.DigestKey{c.Issuance.LookupKey}, Risk: c.Risk, Coordinator: c.Coordinator, SigningKey: signing, VerificationKeys: map[string]ed25519.PublicKey{keyID: public}, Issuer: c.Issuer, Environment: c.Environment, Targets: []ReauthenticationTarget{target}, TTL: time.Minute, IdentifierKey: bytes.Repeat([]byte{227}, 32)})
					if err != nil {
						t.Fatal(err)
					}
					caller := authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Tenant: authorization.TenantID(r.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)}, Action: authorization.Action(action), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}}}
					proof, err := owner.Verify(ctx, ReauthenticationRequest{TenantID: r.TenantID, Session: bearerauth.NewBearerCredential(wire), Password: registration.Password, Target: target, Caller: caller, Network: "192.0.2.13", Device: "lifecycle-browser"})
					if err != nil || proof.Outcome != identity.CommitOutcomeCommitted {
						t.Fatal("actual lifecycle action proof", err)
					}
					primary, err := NewActionPrimarySource(owner, ActionPrimaryConfig{Action: action, Audience: target.Audience, MaximumAge: 15 * time.Minute, Transport: session.CredentialBearer})
					if err != nil {
						t.Fatal(err)
					}
					var retained []byte
					if err = pool.Raw().QueryRow(ctx, `SELECT record FROM identity_password.reauthentication_records WHERE proof_id=$1`, string(proof.Proof.Proof.ID)).Scan(&retained); err != nil {
						t.Fatal(err)
					}
					defer clear(retained)
					for _, step := range []string{"rollback", "commit", "replay"} {
						rollback := step == "rollback"
						id, _ := identity.NewCommandID()
						request := ActionPrimaryRequest{TenantID: r.TenantID, CommandID: id, RecordID: "lifecycle-organization", Session: bearerauth.NewBearerCredential(wire), Proof: proof.Proof, Caller: caller}
						a, err := primary.Prepare(ctx, request)
						if err != nil {
							if step == "replay" {
								continue
							}
							t.Fatal("actual lifecycle preparation", err)
						}
						op := actionPrimaryOperation(action)
						binding := identity.CommandBinding{CommandID: id, TenantID: r.TenantID, UserID: user, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser, RecordID: request.RecordID, OperationID: action, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "lifecycle-test", PolicyVersion: 3, CorrelationID: string(id)}
						command, err := a.Command(binding, nil)
						if err != nil {
							t.Fatal(err)
						}
						if action == organizationDeleteAction && step == "rollback" {
							assertNativeOrganizationDeletionActionScope(t, ctx, primary, request, a, binding)
						}
						p := &organizationPrimaryWorkFixture{primary: a, op: op, command: command, rollback: rollback}
						domain, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: time.Second})
						if err != nil {
							t.Fatal(err)
						}
						audit, err := auditpg.NewIdentityContributor(auditpg.Config{})
						if err != nil {
							t.Fatal(err)
						}
						outbox, err := lifecyclepg.NewContributor()
						if err != nil {
							t.Fatal(err)
						}
						registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audit, outbox, p})
						if err != nil {
							t.Fatal(err)
						}
						coordinator, err := kernel.NewCoordinator(pool, registry, c.Coordinator)
						if err != nil {
							t.Fatal(err)
						}
						plan, err := resetServiceAuditDeclaration(binding, op, registry.Descriptors(), "organization", 0, 1, time.Now().UTC())
						if err != nil {
							t.Fatal(err)
						}
						plan.Feature.Contributor = p.Descriptor()
						plan.Lifecycle.EventType = "organization.archived.v1"
						if action == "identity.organization.restore" {
							plan.Lifecycle.EventType = "organization.restored.v1"
						}
						if action == organizationDeleteAction {
							plan.Lifecycle.EventType = "organization.deletion_requested.v1"
						}
						if action == "identity.passkey.update" {
							plan.Lifecycle.EventType = "identity.passkey.rename_credential"
						}
						if action == "identity.passkey.delete" {
							plan.Lifecycle.EventType = "identity.passkey.remove_credential"
						}
						plan, err = coordinator.PrepareCommandPlan(binding, command, plan)
						if err != nil {
							t.Fatal("lifecycle owner declaration", err)
						}
						reservation, result, err := coordinator.ReserveCommand(ctx, binding, command, plan)
						if err != nil || reservation == (kernel.Reservation{}) {
							t.Fatal("actual lifecycle reservation", err)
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
						if step == "replay" {
							if p.consumed || err == nil || result.Outcome == identity.CommitOutcomeCommitted {
								t.Fatal("one signed action proof admitted another consuming command")
							}
							continue
						} else if rollback {
							if !p.consumed {
								t.Fatal("rollback test never reached successful protected consumption", err)
							}
							if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
								t.Fatal("failed participant consumed proof")
							}
						} else if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
							t.Fatal("actual lifecycle proof consumption", err)
						}
						var consumed bool
						var purpose string
						var original []byte
						if err = pool.Raw().QueryRow(ctx, `SELECT consumed_command_id IS NOT NULL,coalesce(consumed_purpose,''),record FROM identity_password.reauthentication_records WHERE proof_id=$1`, string(proof.Proof.Proof.ID)).Scan(&consumed, &purpose, &original); err != nil {
							t.Fatal(err)
						}
						if consumed == rollback || !bytes.Equal(original, retained) || !rollback && purpose != action {
							t.Fatal("proof consumption/rollback changed original signed custody")
						}
						clear(original)
					}
				})
			}
		})
	})
}
