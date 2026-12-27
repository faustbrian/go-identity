//go:build integration

package postgres

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// Kernel-owner composition only. The anonymous native consumer remains
// responsible for genuine target credentials, guest possession and risk.
type anonymousUpgradeProfilePhase struct {
	*anonymousUpgradeProbe
	profile  *AnonymousUpgradeProfileDomain
	disposal *AnonymousDisposalDomain
	intent   AnonymousUpgradeProfileIntent
	source   AnonymousDisposalIntent
	mode     string
}

func (p *anonymousUpgradeProfilePhase) AnonymousUpgradeProfile(c identity.Command) (AnonymousUpgradeProfileIntent, bool, error) {
	if c != p.expected {
		return AnonymousUpgradeProfileIntent{}, false, invalidAnonymousUpgradeProfile()
	}
	return p.intent, true, nil
}
func (p *anonymousUpgradeProfilePhase) ApplyFeature(ctx context.Context, w Work, c identity.Command) (identity.FeatureReceipt, error) {
	if p.mode != "missing-profile" {
		profile, err := p.profile.Apply(ctx, w, p, c, p.intent)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		if profile.Name != "Guest display" || profile.Version != p.intent.TargetVersion+1 {
			return identity.FeatureReceipt{}, invalidAnonymousUpgradeProfile()
		}
	}
	if _, err := p.disposal.ApplyUpgrade(ctx, w, p, c, p.source); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.mode == "native-failure" {
		return identity.FeatureReceipt{}, identity.UnavailableError{}
	}
	_, err := w.Exec(ctx, `INSERT INTO public.identity_test_anonymous_effect(command_id,user_id) VALUES($1,$2)`, string(p.intent.Binding.CommandID), p.intent.Binding.RecordID)
	return identity.FeatureReceipt{Operation: anonymousUpgradeOperation(), BeforeVersion: 1, AfterVersion: 2}, err
}
func (p *anonymousUpgradeProfilePhase) CheckFeatureCommit(ctx context.Context, w Work, c identity.Command) error {
	if p.mode == "final-failure" {
		return identity.ForbiddenError{}
	}
	return p.disposal.CheckUpgrade(ctx, w, p, c, p.source)
}
func (*anonymousUpgradeProfilePhase) RecoverParticipant(ctx context.Context, w RecoveryWork) (RecoveryStatus, error) {
	return recoveryTestEvidence(ctx, w, "public.identity_test_anonymous_effect")
}

func createAnonymousUpgradeProfileSource(t *testing.T, ctx context.Context, pool *database.Pool, repo *Repository, intent AnonymousCreationIntent) AnonymousAuthorityRecord {
	t.Helper()
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	intent.Creation.Binding.CommandID, intent.Creation.Binding.UserID = commandID, identity.UserID(id)
	intent.Placeholder.ID, intent.Placeholder.UserID, intent.Placeholder.CanonicalValue = identity.IdentifierID(id), identity.UserID(id), string(id)+"@anonymous.invalid"
	b, op := intent.Creation.Binding, anonymousCreationOperation()
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, 1
	b.UserID, b.AnonymousFlowID = "", string(commandID)
	fields, err := AnonymousCreationFields(intent)
	if err != nil {
		t.Fatal(err)
	}
	command := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields})
	domain, err := NewAnonymousCreationDomain(repo)
	if err != nil {
		t.Fatal(err)
	}
	p := &anonymousCreationPhase{domain: domain, intent: intent, expected: command, mode: "commit"}
	registry, err := NewContributorRegistry([]Contributor{repo, &anonymousCreationAuditPhase{}, &recoveryLifecyclePhase{}, p})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
	if err != nil {
		t.Fatal(err)
	}
	plan := anonymousOwnerTestPlan(t, coordinator, registry, command, "anonymous.created.v1", 0, 0)
	reservation, _, err := coordinator.ReserveCommand(ctx, b, command, plan)
	if err != nil {
		t.Fatal(err)
	}
	w, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		t.Fatal(err)
	}
	result, err := coordinator.ApplyFeature(ctx, w, command)
	if err != nil {
		_, _ = coordinator.Abort(w, err)
		t.Fatal(err)
	}
	result, err = coordinator.Commit(w, result)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("profile source creation", err)
	}
	source, err := repo.GetAnonymousAuthority(ctx, identity.UserStatusQuery{TenantID: b.TenantID, UserID: identity.UserID(id)})
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func TestAnonymousUpgradeProfilePostgresAtomicTransfer(t *testing.T) {
	ctx, pool, _ := anonymousKernelDatabase(t)
	if _, err := pool.Raw().Exec(ctx, anonymousUpgradeDisposalSQL); err != nil {
		t.Fatal(err)
	}
	schema := storageSchema()
	schema.ID = "anonymous-display"
	schema.Fields[0].WriteAuthorization, schema.Fields[0].Sensitivity = identity.FieldWriteSystem, identity.SensitivityPublic
	repository, err := NewRepository(pool, Config{MaximumDuration: time.Second, AttributeSchemas: []identity.AttributeSchema{schema}})
	if err != nil {
		t.Fatal(err)
	}
	profile, err := NewAnonymousUpgradeProfileDomain(repository, AnonymousUpgradeProfileConfig{SourceSchema: ProfileSchemaRef{ID: schema.ID, Version: 1}, SourceField: "empty", TargetSchema: ProfileSchemaRef{ID: schema.ID, Version: 1}})
	if err != nil {
		t.Fatal(err)
	}
	disposal, err := NewAnonymousDisposalDomain(repository)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"commit", "missing-profile", "stale-source", "stale-target", "native-failure", "outbox-failure", "final-failure"} {
		t.Run(mode, func(t *testing.T) {
			creation := anonymousCreationIntentFixture()
			creation.Creation.Binding.SchemaID = schema.ID
			creation.Creation.Attributes[0].Value.Scalar.String = "Guest display"
			guest := createAnonymousUpgradeProfileSource(t, ctx, pool, repository, creation)
			target, _ := identity.NewSubjectID()
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',7);`, string(guest.User.TenantID), string(target)); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_profiles(tenant_id,user_id,name,image) VALUES($1,$2,'Permanent display','https://example.invalid/permanent.png')`, string(guest.User.TenantID), string(target)); err != nil {
				t.Fatal(err)
			}
			targetValues := storageValues()
			targetValues[0].Value.Scalar.String = "Target additional field"
			targetDocument, err := encodeAttributeDocument(schema, targetValues)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_attributes(tenant_id,user_id,schema_id,schema_version,encoding_version,document) VALUES($1,$2,$3,1,1,$4)`, string(guest.User.TenantID), string(target), schema.ID, targetDocument); err != nil {
				t.Fatal(err)
			}
			snapshot, err := repository.GetAnonymousDisposal(ctx, identity.UserStatusQuery{TenantID: guest.User.TenantID, UserID: guest.User.ID})
			if err != nil {
				t.Fatal(err)
			}
			source := AnonymousDisposalIntent{Snapshot: snapshot, Action: AnonymousDisposeDelete, RetentionPolicyVersion: 1}
			b, plan := anonymousUpgradePlanFixture(t)
			b.CommandID, _ = identity.NewCommandID()
			b.TenantID, b.UserID, b.ActorID, b.ActorKind, b.RecordID = guest.User.TenantID, identity.UserID(target), identity.ActorID(target), authorization.SubjectUser, string(guest.User.ID)
			intent, err := profile.Read(ctx, b)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "stale-source" {
				intent.SourceVersion++
			}
			if mode == "stale-target" {
				if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET version=8 WHERE tenant_id=$1 AND user_id=$2`, string(b.TenantID), string(b.UserID)); err != nil {
					t.Fatal(err)
				}
			}
			fields, _ := AnonymousDisposalFields(source)
			transfer, err := AnonymousUpgradeProfileFields(intent)
			if err != nil {
				t.Fatal(err)
			}
			command := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: b, Operation: plan.Feature.Operation, Fields: append(fields, transfer...)})
			p := &anonymousUpgradeProfilePhase{anonymousUpgradeProbe: &anonymousUpgradeProbe{scopeFeatureParticipant: scopeFeatureParticipant{operations: []identity.FeatureOperation{anonymousUpgradeOperation()}}, expected: command, proof: *plan.Capability}, profile: profile, disposal: disposal, intent: intent, source: source, mode: mode}
			outbox := &recoveryLifecyclePhase{domainLifecyclePhase: domainLifecyclePhase{fail: mode == "outbox-failure"}}
			registry, err := NewContributorRegistry([]Contributor{repository, &anonymousCreationAuditPhase{}, outbox, p, &upgradeKernelCounter{}, &upgradeKernelCapability{}})
			if err != nil {
				t.Fatal(err)
			}
			coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
			if err != nil {
				t.Fatal(err)
			}
			plan.Contributors = registry.Descriptors()
			seed, err := securityMutationAudit(ctx, b, 1, 2, time.Now().UTC().Truncate(time.Microsecond), "committed", plan.Audits[0].EventType, "anonymous", b.RecordID, "protected", true)
			if err != nil {
				t.Fatal(err)
			}
			plan.Audits[0].BindingDigest, err = FeatureAuditBindingDigest(b, plan.Feature.Operation, "anonymous", seed)
			if err != nil {
				t.Fatal(err)
			}
			plan, err = coordinator.PrepareCommandPlan(b, command, plan)
			if err != nil {
				t.Fatal(err)
			}
			reservation, _, err := coordinator.ReserveCommand(ctx, b, command, plan)
			if err != nil {
				t.Fatal(err)
			}
			w, err := coordinator.Begin(ctx, reservation)
			if err != nil {
				t.Fatal(err)
			}
			result, applyErr := coordinator.ApplyFeature(ctx, w, command)
			if applyErr != nil {
				result, _ = coordinator.Abort(w, applyErr)
			} else {
				result, err = coordinator.Commit(w, result)
			}
			committed := mode == "commit"
			if (result.Outcome == identity.CommitOutcomeCommitted) != committed || committed && (err != nil || applyErr != nil) {
				t.Fatal("selected profile/source atomic outcome", err, applyErr)
			}
			var name, image, targetVersion, epoch, sourceStatus string
			if err := pool.Raw().QueryRow(ctx, `SELECT p.name,p.image,u.version::text,u.authority_version::text,(SELECT status FROM identity.users WHERE tenant_id=u.tenant_id AND user_id=$3) FROM identity.users u JOIN identity.user_profiles p USING(tenant_id,user_id) WHERE u.tenant_id=$1 AND u.user_id=$2`, string(b.TenantID), string(b.UserID), b.RecordID).Scan(&name, &image, &targetVersion, &epoch, &sourceStatus); err != nil {
				t.Fatal(err)
			}
			wantName, wantTargetVersion, wantSource := "Permanent display", "7", "active"
			if committed {
				wantName, wantTargetVersion, wantSource = "Guest display", "8", "deleted"
			}
			if mode == "stale-target" {
				wantTargetVersion = "8"
			}
			if name != wantName || image != "https://example.invalid/permanent.png" || targetVersion != wantTargetVersion || epoch != "1" || sourceStatus != wantSource {
				t.Fatal("target fields/authority or source disposal escaped atomic profile policy")
			}
			var afterDocument []byte
			if err := pool.Raw().QueryRow(ctx, `SELECT document FROM identity.user_attributes WHERE tenant_id=$1 AND user_id=$2`, string(b.TenantID), string(b.UserID)).Scan(&afterDocument); err != nil || !bytes.Equal(afterDocument, targetDocument) {
				t.Fatal("name transfer changed complete target attribute document", err)
			}
			if committed {
				_, replay, err := coordinator.ReserveCommand(ctx, b, command, plan)
				if err != nil || replay.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("profile transfer replay lost original result", err)
				}
			}
		})
	}
}
