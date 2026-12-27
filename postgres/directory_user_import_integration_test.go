//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
)

func TestDirectoryUserImportNativeAuthorizedCommand(t *testing.T) {
	ctx, pool, repo := newAccountAuthorityStore(t)
	const (
		tenantID       = "tenant-a"
		sourceID       = "test-directory"
		actorID        = "directory-importer"
		globalID       = "import-deployment"
		actorNamespace = "directory-import-writers"
		canonicalUser  = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
		terminalUser   = "01ARZ3NDEKTSV4RRFFQ69G5FAX"
		anonymizedUser = "01ARZ3NDEKTSV4RRFFQ69G5FAY"
	)
	base := AccountMigrationSource{Base: CredentialMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	source := DirectoryUserImportMigrationSource{Base: DirectoryAuthorityMigrationSource{Base: base, Version: 13, GlobalAuthorityID: globalID, TenantIDs: []identity.TenantID{tenantID}}, Version: 14}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal("load import fixture history", err)
	}
	authorizationSchema, err := authority.AuthoritySchemaMigration(2)
	if err != nil {
		t.Fatal("load authority owner schema", err)
	}
	for _, statement := range []string{history[len(history)-2].UpSQL(), history[len(history)-1].UpSQL(), authorizationSchema.Up, `
CREATE TABLE public.identity_test_audits(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE);
CREATE TABLE public.identity_test_lifecycle(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE);`} {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin fixture migration", err)
		}
		if _, err := tx.Exec(ctx, statement); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("install fixture migration", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal("commit fixture migration", err)
		}
	}
	scope := authority.AuthorityScope{TenantID: tenantID, PolicyNamespace: actorNamespace, SubjectID: actorID}
	bootstrap, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal("begin import actor bootstrap", err)
	}
	defer bootstrap.Rollback(ctx)
	if _, err := authority.InitializeAuthority(ctx, bootstrap, scope, time.Second); err != nil {
		t.Fatal("bootstrap real import actor authority", err)
	}
	if err := bootstrap.Commit(ctx); err != nil {
		t.Fatal("commit real import actor authority", err)
	}
	registry, err := NewContributorRegistry([]Contributor{repo, &domainAuditPhase{}, &domainLifecyclePhase{}})
	if err != nil {
		t.Fatal("register the native Work owners", err)
	}
	policy := CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
		r := dc.Request
		outcome := authorization.Deny
		if dc.PolicyRevision == 9 && r.Tenant == tenantID && r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == actorID && r.Action == identity.DirectoryUserImportOperation && r.Resource.Type == "identity.user" && (r.Resource.ID == canonicalUser || r.Resource.ID == terminalUser || r.Resource.ID == anonymizedUser) {
			outcome = authorization.Allow
		}
		return authorization.Decision{Outcome: outcome, Revision: 9}, nil
	})}
	coord, err := NewCoordinator(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 2 * time.Second, LeaseDuration: 5 * time.Second, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: &policy, AdmissionPolicy: &policy})
	if err != nil {
		t.Fatal("compose the native coordinator", err)
	}
	service, err := NewDirectoryUserImportService(coord, repo, DirectoryUserImportServiceConfig{
		TenantID: tenantID, SourceID: sourceID, ActorID: actorID, GlobalAuthorityID: globalID,
		ActorPolicyNamespace: actorNamespace, PolicyID: "directory-import", RetentionPolicyVersion: 1,
		ValidateCanonicalUserID: func(_ context.Context, user identity.UserID) error {
			if user != canonicalUser && user != terminalUser && user != anonymizedUser {
				return identity.InvalidInputError{Field: "user_id"}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal("compose the authorized native importer", err)
	}
	request := func(user identity.UserID, external identity.DirectoryExternalID, version uint64, state identity.DirectoryUserSourceState) DirectoryUserImportRequest {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return DirectoryUserImportRequest{CommandID: id, GlobalVersion: 1, TenantVersion: 1, ActorVersion: 1, Snapshot: identity.DirectoryUserImportSnapshot{TenantID: tenantID, SourceID: sourceID, ExternalID: external, UserID: user, SourceVersion: version, State: state},
			Caller: authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: tenantID, Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: actorID}, Action: identity.DirectoryUserImportOperation, Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}}}}
	}
	existing := func(user identity.UserID, external identity.DirectoryExternalID, version uint64, state identity.DirectoryUserSourceState) DirectoryUserImportRequest {
		req := request(user, external, version, state)
		req.ExpectedUserVersion = 1
		return req
	}
	first := request(canonicalUser, "stable-directory-key", 41, identity.DirectoryUserSourcePresent)
	denied := first
	denied.Caller.Request.Subject.ID = "different-importer"
	if got, err := service.Import(ctx, denied); err == nil || got.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("wrong source importer gained write authority")
	}
	inserted, err := service.Import(ctx, first)
	if err != nil || inserted.Outcome != identity.CommitOutcomeCommitted || inserted.User != (identity.User{TenantID: tenantID, ID: canonicalUser, Status: identity.StatusActive, Version: 1}) || inserted.DirectoryUserImport == nil || inserted.DirectoryUserImport.Disposition != identity.DirectoryUserImportInsert {
		t.Fatal("empty native import failed to preserve the canonical user", err)
	}
	if repeated, err := service.Import(ctx, first); err != nil || repeated.DirectoryUserImport == nil || *repeated.DirectoryUserImport != *inserted.DirectoryUserImport || repeated.AuditEventID != inserted.AuditEventID {
		t.Fatal("same command did not return the original historical receipt", err)
	}
	advanced, err := service.Import(ctx, existing(canonicalUser, "stable-directory-key", 42, identity.DirectoryUserSourcePresent))
	if err != nil || advanced.Outcome != identity.CommitOutcomeCommitted || advanced.User != inserted.User || advanced.DirectoryUserImport == nil || advanced.DirectoryUserImport.Disposition != identity.DirectoryUserImportAdvance || advanced.DirectoryUserImport.SourceVersion != 42 {
		t.Fatal("source advancement was conflated with user lifecycle", err)
	}
	for _, tc := range []struct {
		input DirectoryUserImportRequest
		want  error
	}{
		{existing(canonicalUser, "stable-directory-key", 41, identity.DirectoryUserSourcePresent), identity.ErrDirectoryUserImportStale},
		{request(terminalUser, "stable-directory-key", 43, identity.DirectoryUserSourcePresent), identity.ErrDirectoryUserImportConflict},
	} {
		if got, err := service.Import(ctx, tc.input); !errors.Is(err, tc.want) || got.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("stale or conflicting directory input did not remain denied", err)
		}
	}
	tombstone, err := service.Import(ctx, request(terminalUser, "retired-directory-key", 12, identity.DirectoryUserSourceTombstone))
	if err != nil || tombstone.Outcome != identity.CommitOutcomeCommitted || tombstone.User.Status != identity.StatusDeleted || tombstone.User.ID != terminalUser {
		t.Fatal("native import did not establish the terminal identifier", err)
	}
	// An anonymized user keeps its row with its authority erased; importing
	// that ID is refused, so no import can re-provision it.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'anonymized',3)`, string(tenantID), anonymizedUser); err != nil {
		t.Fatal(err)
	}
	for _, input := range []DirectoryUserImportRequest{
		request(anonymizedUser, "anonymized-directory-key", 1, identity.DirectoryUserSourcePresent),
		existing(anonymizedUser, "anonymized-directory-key", 1, identity.DirectoryUserSourcePresent),
	} {
		if got, err := service.Import(ctx, input); err == nil || got.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("an anonymized user ID was imported again", err)
		}
	}
	var anonymizedStatus string
	if err := pool.Raw().QueryRow(ctx, `SELECT status FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(tenantID), anonymizedUser).Scan(&anonymizedStatus); err != nil || anonymizedStatus != "anonymized" {
		t.Fatal("the anonymized user changed", anonymizedStatus, err)
	}
	if got, err := service.Import(ctx, existing(terminalUser, "retired-directory-key", 13, identity.DirectoryUserSourcePresent)); !errors.Is(err, identity.ErrDirectoryUserImportTerminal) || got.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("terminal source could be reactivated", err)
	}
	recovered, err := service.Recover(ctx, first.CommandID, canonicalUser, first.Caller)
	if err != nil || recovered.AuditEventID != inserted.AuditEventID || recovered.DirectoryUserImport == nil || *recovered.DirectoryUserImport != *inserted.DirectoryUserImport {
		t.Fatal("recovery substituted current mapping for the original receipt", err)
	}
	acl, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal("begin import actor epoch change", err)
	}
	defer acl.Rollback(ctx)
	if _, err := authority.AdvanceAuthority(ctx, acl, scope, 1, time.Second); err != nil {
		t.Fatal("advance actor authority", err)
	}
	if err := acl.Commit(ctx); err != nil {
		t.Fatal("commit actor authority", err)
	}
	old := existing(canonicalUser, "stable-directory-key", 43, identity.DirectoryUserSourcePresent)
	got, err := service.Import(ctx, old)
	var forbidden identity.ForbiddenError
	if !errors.As(err, &forbidden) || got.Outcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("stale actor evidence was not durably denied", err)
	}
	var sourceVersion string
	if err := pool.Raw().QueryRow(ctx, `SELECT source_version::text FROM identity.directory_user_imports
WHERE tenant_id=$1 AND source_id=$2 AND user_id=$3`, tenantID, sourceID, canonicalUser).Scan(&sourceVersion); err != nil || sourceVersion != "42" {
		t.Fatal("denied attempts changed the canonical mapping", err)
	}
	var audits, lifecycle int
	if err := pool.Raw().QueryRow(ctx, `SELECT
	(SELECT count(*) FROM public.identity_test_audits),
	(SELECT count(*) FROM public.identity_test_lifecycle)`).Scan(&audits, &lifecycle); err != nil || audits != 9 || lifecycle != 2 {
		t.Fatalf("expected one audit per reserved command, the two refused anonymized imports included, and lifecycle for the two insertions; audits=%d lifecycle=%d: %v", audits, lifecycle, err)
	}
}
