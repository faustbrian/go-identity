//go:build integration

package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// These native SQL seams exercise the real coordinator and provider-account
// authority. They contain no token material and do not establish vault, provider,
// session/CSRF, portable adapter, HTTP or replay interoperability.
type oauthTokenAccessParticipant struct {
	expected               identity.Command
	account                ProviderAccountAdmission
	omitFinalAccountCheck  bool
	applyCalls, finalCalls int
}

func (*oauthTokenAccessParticipant) Descriptor() ContributorDescriptor {
	return OAuthAccountAccessTokenRegistration().Contributor
}

func (*oauthTokenAccessParticipant) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{OAuthAccountAccessTokenRegistration().Operation}
}

func (p *oauthTokenAccessParticipant) ValidateFeatureCommand(command identity.Command, _ CommandPlan) error {
	if command != p.expected {
		return invalidPlan()
	}
	return nil
}

func (p *oauthTokenAccessParticipant) ApplyFeature(ctx context.Context, w Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	checkedAt, err := w.RequireOAuthAccountAccessToken(ctx, p, command, p.account)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if checkedAt.IsZero() {
		return identity.FeatureReceipt{}, invalidWork()
	}
	return identity.FeatureReceipt{Operation: OAuthAccountAccessTokenRegistration().Operation, BeforeVersion: 7, AfterVersion: 7}, nil
}

func (p *oauthTokenAccessParticipant) CheckFeatureCommit(ctx context.Context, w Work, command identity.Command) error {
	p.finalCalls++
	if err := w.RequireFeatureExecutionCommand(ctx, p, command); err != nil {
		return err
	}
	if p.omitFinalAccountCheck {
		return nil
	}
	checkedAt, err := w.RequireOAuthAccountAccessToken(ctx, p, command, p.account)
	if err == nil && checkedAt.IsZero() {
		return invalidWork()
	}
	return err
}

func (*oauthTokenAccessParticipant) RecoverParticipant(context.Context, RecoveryWork) (RecoveryStatus, error) {
	return RecoveryUnknown, identity.UnavailableError{}
}

type oauthTokenAccessAuditParticipant struct {
	successAttempted bool
}

func (*oauthTokenAccessAuditParticipant) Descriptor() ContributorDescriptor {
	return (&domainAuditPhase{}).Descriptor()
}

func (p *oauthTokenAccessAuditParticipant) PersistAudits(ctx context.Context, w Work) error {
	records, err := w.StagedAudits()
	if err != nil {
		return err
	}
	for _, staged := range records {
		record := staged.Record
		attributes := record.Attributes()
		succeeded := record.Outcome() == audit.OutcomeSucceeded
		p.successAttempted = p.successAttempted || succeeded
		if _, err := w.Exec(ctx, `INSERT INTO public.identity_test_oauth_access_audits
 (event_id,command_id,succeeded,action,subject_type,subject_id,retention_class,before_version,after_version,no_change)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, record.ID(), attributes["command.id"], succeeded,
			record.Action(), record.Subject().Type(), record.Subject().ID(), attributes["retention.class"],
			attributes["aggregate.before_version"], attributes["aggregate.after_version"], record.Changes().NoChange()); err != nil {
			return err
		}
	}
	return nil
}

func (*oauthTokenAccessAuditParticipant) RecoverParticipant(context.Context, RecoveryWork) (RecoveryStatus, error) {
	return RecoveryUnknown, identity.UnavailableError{}
}

func TestOAuthAccountAccessTokenAuditOnlyPostgres(t *testing.T) {
	ctx, pool, repository := newAccountAuthorityStore(t)
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_oauth_access_audits(
 event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE,succeeded boolean NOT NULL,
 action text NOT NULL,subject_type text NOT NULL,subject_id text NOT NULL,retention_class text NOT NULL,
 before_version text NOT NULL,after_version text NOT NULL,no_change boolean NOT NULL);
 INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version,identifier_version,credential_version)
 VALUES('oauth-access','user','active',101,11,13,17);
 INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 VALUES('oauth-access','user','provider-ref',3,'identity/oauth',7,true);
 WITH metadata AS (SELECT 'oidc-local'::text AS provider,'https://issuer.example'::text AS issuer,'subject-one'::text AS subject)
 INSERT INTO identity.accounts(tenant_id,user_id,account_id,provider,issuer,subject,subject_key,version,social_link_version,linked)
 SELECT 'oauth-access','user','account',provider,issuer,subject,
 sha256(convert_to(octet_length(provider)::text||':'||provider||octet_length(issuer)::text||':'||issuer||octet_length(subject)::text||':'||subject,'UTF8')),5,3,true FROM metadata;
 INSERT INTO identity.account_credentials(tenant_id,user_id,credential_id,account_id)
 VALUES('oauth-access','user','provider-ref','account')`); err != nil {
		t.Fatal("seed exact owned provider account", err)
	}
	account := ProviderAccountAdmission{
		Account:           identity.Account{ID: "account", TenantID: "oauth-access", UserID: "user", Provider: "oidc-local", Issuer: "https://issuer.example", Subject: "subject-one", Version: 5},
		SocialLinkVersion: 3,
		Credential: CredentialAdmission{
			Credential:           identity.CredentialRef{ID: "provider-ref", TenantID: "oauth-access", UserID: "user", Kind: identity.CredentialProvider, Owner: "identity/oauth", Version: 7},
			UserAuthorityVersion: 11, IdentifierAuthorityVersion: 13, CredentialAuthorityVersion: 17,
		},
	}
	for _, mode := range []string{"current-owned-account", "missing-final-account-check"} {
		t.Run(mode, func(t *testing.T) {
			registration := OAuthAccountAccessTokenRegistration()
			id, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			binding := identity.CommandBinding{
				CommandID: id, TenantID: account.Account.TenantID, UserID: account.Account.UserID,
				ActorID: identity.ActorID(account.Account.UserID), ActorKind: authorization.SubjectUser, RecordID: string(account.Account.ID),
				OperationID: registration.Operation.OperationID, SchemaID: registration.Operation.SchemaID, SchemaVersion: 1,
				PolicyID: "provider-policy", PolicyVersion: 3, CorrelationID: string(id),
			}
			scopeDigest := [32]byte{1}
			command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{
				Binding: binding, Operation: registration.Operation,
				Fields: []identity.FeatureField{
					{Name: "account-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 5}},
					{Name: "social-link-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 3}},
					{Name: "vault-generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 7}},
					{Name: "refresh-policy", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "stored-only"}},
					{Name: "scope-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: scopeDigest[:]}},
				},
			})
			if err != nil {
				t.Fatal("construct audit-only access command", err)
			}
			participant := &oauthTokenAccessParticipant{expected: command, account: account, omitFinalAccountCheck: mode == "missing-final-account-check"}
			auditing := &oauthTokenAccessAuditParticipant{}
			registry, err := NewContributorRegistry([]Contributor{repository, participant, auditing})
			if err != nil {
				t.Fatal(err)
			}
			coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{
				MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute,
				CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}},
			})
			if err != nil {
				t.Fatal(err)
			}
			declaration := CommandPlan{
				Feature: &registration, SubjectType: "account", OAuthAccountAccessTokenGeneration: 7, Contributors: registry.Descriptors(),
				Audits: []AuditPlan{{
					EventType: "identity.oauth.access_token_disclosed", SchemaVersion: 1, RetentionClass: "protected",
					RetentionPolicyVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384,
					BindingDigest: securityAuditScopeDigest(binding, &registration.Operation, "account", binding.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1"),
				}},
			}
			plan, err := coordinator.PrepareCommandPlan(binding, command, declaration)
			if err != nil {
				t.Fatal("prepare protected audit without lifecycle or outbox participant", err)
			}
			reservation, reserved, err := coordinator.ReserveCommand(ctx, binding, command, plan)
			if err != nil || reserved.Outcome != identity.CommitOutcomeInProgress {
				t.Fatal("reserve audit-only command", err)
			}
			work, err := coordinator.Begin(ctx, reservation)
			if err != nil {
				t.Fatal("begin original Work", err)
			}
			defer coordinator.Abort(work, identity.UnavailableError{})
			result, err := coordinator.ApplyFeature(ctx, work, command)
			if err != nil {
				t.Fatal("current owned provider account must pass Apply", err)
			}
			result, executionErr := coordinator.Commit(work, result)
			if participant.applyCalls != 1 || participant.finalCalls != 1 || !auditing.successAttempted {
				t.Fatalf("execution did not reach persisted success audit and final native check: apply=%d final=%d success_attempted=%t outcome=%v error=%v", participant.applyCalls, participant.finalCalls, auditing.successAttempted, result.Outcome, executionErr)
			}
			committed := mode == "current-owned-account"
			if committed {
				if executionErr != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.BeforeVersion != 7 || result.Feature.AfterVersion != 7 {
					t.Fatal("exact owned account did not commit unchanged generation", result.Outcome, executionErr)
				}
			} else if executionErr == nil || result.Outcome != identity.CommitOutcomeNotCommitted {
				t.Fatal("missing final account check did not deny disclosure", result.Outcome, executionErr)
			}

			var successAudits, failureAudits, exactAudits int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FILTER(WHERE succeeded),count(*) FILTER(WHERE NOT succeeded),
 count(*) FILTER(WHERE action='identity.oauth.access_token_disclosed' AND subject_type='account' AND subject_id=$2
 AND retention_class='protected' AND ((succeeded AND before_version='7' AND after_version='7')
 OR (NOT succeeded AND before_version='0' AND after_version='0' AND no_change)))
 FROM public.identity_test_oauth_access_audits WHERE command_id=$1`, string(id), binding.RecordID).Scan(&successAudits, &failureAudits, &exactAudits); err != nil {
				t.Fatal(err)
			}
			if exactAudits != 1 || committed && (successAudits != 1 || failureAudits != 0) || !committed && (successAudits != 0 || failureAudits != 1) {
				t.Fatal("protected audit was lost or a rolled-back success survived", successAudits, failureAudits, exactAudits)
			}
			var accountVersion, linkVersion, userVersion, credentialVersion string
			if err := pool.Raw().QueryRow(ctx, `SELECT a.version::text,a.social_link_version::text,u.version::text,c.version::text
 FROM identity.accounts a JOIN identity.users u USING(tenant_id,user_id)
 JOIN identity.account_credentials m USING(tenant_id,user_id,account_id)
 JOIN identity.credential_references c USING(tenant_id,user_id,credential_id)
 WHERE a.tenant_id=$1 AND a.user_id=$2 AND a.account_id=$3`, string(binding.TenantID), string(binding.UserID), binding.RecordID).Scan(&accountVersion, &linkVersion, &userVersion, &credentialVersion); err != nil {
				t.Fatal(err)
			}
			if accountVersion != "5" || linkVersion != "3" || userVersion != "101" || credentialVersion != "7" {
				t.Fatal("audit-only access changed account, link, user or credential versions")
			}
			observed, err := coordinator.readCommand(ctx, id)
			if err != nil || observed.state == nil || (*observed.state == "committed") != committed {
				t.Fatal("durable journal disagreed with native outcome", err)
			}
			retainedPlan, _, err := observedCommandPlan(binding, &registration.Operation, observed)
			if err != nil || retainedPlan.OAuthAccountAccessTokenGeneration != 7 || retainedPlan.Lifecycle != nil || retainedPlan.Delivery != nil || len(retainedPlan.Contributors) != 3 || result.Cascade != nil {
				t.Fatal("audit-only journal introduced lifecycle, outbox or a different generation", err)
			}
			query, _ := queryInputs(binding)
			retained, receiptErr := commandReceipt(query, observed, nil)
			if retained.Validate() != nil || retained.Binding != binding || retained.Outcome != result.Outcome || retained.Feature == nil || result.Feature == nil || *retained.Feature != *result.Feature || retained.AuditEventID != result.AuditEventID || committed && receiptErr != nil || !committed && receiptErr == nil {
				t.Fatal("durable receipt lost the original audit-only result", receiptErr)
			}
		})
	}
}
