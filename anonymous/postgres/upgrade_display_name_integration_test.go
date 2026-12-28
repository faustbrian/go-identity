//go:build integration

package anonymouspostgres_test

import (
	"context"
	"errors"
	"fmt"
	kernel "github.com/faustbrian/go-identity/postgres"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/anonymous"
	anonymouspg "github.com/faustbrian/go-identity/anonymous/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

func selectedDisplayConfiguration(j nativeUpgradeJourney) anonymouspg.DisplayNameTransferConfig {
	return anonymouspg.DisplayNameTransferConfig{SourceSchema: j.f.config.FieldSchema, SourceField: j.f.config.DisplayNameField, TargetSchema: j.f.config.FieldSchema}
}

func installSelectedDisplayHistory(t *testing.T, j nativeUpgradeJourney) {
	t.Helper()
	installUpgradeCollisions(t, j)
	for _, source := range []migrations.Source{
		anonymouspg.UpgradeDisplayNameMigrationSource{Schema: "anonymous_store", Version: 74},
		anonymouspg.UpgradeDisplayNameValidationMigrationSource{Schema: "anonymous_store", Version: 75},
	} {
		steps, err := source.Load(j.f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			// These are distinct real transactions: NOT VALID expansion never
			// retains its DDL lock through the journal validation scan.
			tx, err := j.f.pool.Raw().Begin(j.f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(j.f.ctx, step.UpSQL()); err != nil {
				_ = tx.Rollback(j.f.ctx)
				t.Fatal("selected display history", err)
			}
			if err = tx.Commit(j.f.ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func newSelectedDisplayJourney(t *testing.T) nativeUpgradeJourney {
	t.Helper()
	j := newNativeUpgradeJourney(t)
	installSelectedDisplayHistory(t, j)
	guest, _ := j.guest.Bindings()
	targetArgs := []any{string(j.request.TenantID), string(upgradeTargetID)}
	for _, seed := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.user_profiles(tenant_id,user_id,name,image) VALUES($1,$2,'Permanent display','https://example.invalid/permanent.png')`, targetArgs},
		// Use the real creation owner's encoded document, not a second codec.
		{`INSERT INTO identity.user_attributes(tenant_id,user_id,schema_id,schema_version,encoding_version,document) SELECT tenant_id,$2,schema_id,schema_version,encoding_version,document FROM identity.user_attributes WHERE tenant_id=$1 AND user_id=$3`, []any{string(j.request.TenantID), string(upgradeTargetID), string(guest.UserID)}},
		{`INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at) VALUES($1,$2,'email','email','permanent@example.test',true,true,1,2,1,clock_timestamp())`, targetArgs},
	} {
		if _, err := j.f.pool.Raw().Exec(j.f.ctx, seed.sql, seed.args...); err != nil {
			t.Fatal("pre-existing permanent profile fixture", err)
		}
	}
	service, err := anonymouspg.NewUpgradeServiceWithDisplayNameTransfer(j.f.pool, j.config, j.f.keys, selectedDisplayConfiguration(j))
	if err != nil {
		t.Fatal("selected native composition", err)
	}
	j.service = service
	j.request.Plan.Conflicts = []anonymous.Conflict{{Field: "profile.display_name", Disposition: anonymous.KeepSource}, {Field: "identifier.email", Disposition: anonymous.KeepTarget}}
	return j
}

type selectedDisplaySnapshot struct {
	protected string
	name      string
	version   uint64
}

func readSelectedDisplaySnapshot(t *testing.T, j nativeUpgradeJourney) selectedDisplaySnapshot {
	t.Helper()
	var got selectedDisplaySnapshot
	if err := j.f.pool.Raw().QueryRow(j.f.ctx, `SELECT jsonb_build_array(
 to_jsonb(u)-'version',p.image,
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY schema_id) FROM identity.user_attributes a WHERE tenant_id=$1 AND user_id=$2),
 (SELECT jsonb_agg(to_jsonb(i) ORDER BY identifier_id) FROM identity.identifiers i WHERE tenant_id=$1 AND user_id=$2),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY credential_id) FROM identity.credential_references c WHERE tenant_id=$1 AND user_id=$2),
 (SELECT to_jsonb(s) FROM session_store.sessions s WHERE tenant_id=$1 AND session_id='permanent-target-session'),
 (SELECT to_jsonb(f) FROM identity_mfa.factor_authorities f WHERE tenant_id=$1 AND user_id=$2)
 )::text,p.name,u.version FROM identity.users u JOIN identity.user_profiles p USING(tenant_id,user_id) WHERE u.tenant_id=$1 AND u.user_id=$2`, string(j.request.TenantID), string(upgradeTargetID)).Scan(&got.protected, &got.name, &got.version); err != nil {
		t.Fatal(err)
	}
	return got
}

func assertSelectedDisplayCommitted(t *testing.T, j nativeUpgradeJourney, before selectedDisplaySnapshot) selectedDisplaySnapshot {
	t.Helper()
	after := readSelectedDisplaySnapshot(t, j)
	if after.protected != before.protected || after.name != "Guest" || after.version != before.version+1 {
		t.Fatal("selected effect did not copy only admitted name with one profile CAS")
	}
	var field string
	var disposition, grants, uses, upgrades int
	if err := j.f.pool.Raw().QueryRow(j.f.ctx, `SELECT merge_fields[2],merge_dispositions[2],
 (SELECT count(*) FROM public.capability_identity_one_use WHERE purpose='identity.anonymous.upgrade'),
 (SELECT coalesce(sum(uses),0) FROM public.capability_identity_one_use WHERE purpose='identity.anonymous.upgrade'),
 (SELECT count(*) FROM anonymous_store.upgrades) FROM anonymous_store.upgrades`).Scan(&field, &disposition, &grants, &uses, &upgrades); err != nil || field != "profile.display_name" || disposition != 1 || grants != 1 || uses != 1 || upgrades != 1 {
		t.Fatal("selected plan lost its original journal/grant", err)
	}
	return after
}

func TestNativeAnonymousUpgradeSelectedDisplayName(t *testing.T) {
	j := newSelectedDisplayJourney(t)
	before := readSelectedDisplaySnapshot(t, j)
	out, err := j.service.Upgrade(j.f.ctx, j.request)
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted || out.Replayed || out.Session.Token == (session.Token{}) || out.CSRFToken == (session.CSRFToken{}) {
		t.Fatal("selected upgrade did not commit/deliver", err, out.Outcome)
	}
	after := assertSelectedDisplayCommitted(t, j, before)
	reader, err := sessionpg.NewSessionService(j.f.pool, j.config.Target)
	if err != nil {
		t.Fatal(err)
	}
	credential, _ := session.NewCredential(session.CredentialCookie, out.Session.Token)
	got, err := reader.Get(j.f.ctx, session.GetRequest{TenantID: j.request.TenantID, Credential: credential})
	if err != nil || !got.Authenticated {
		t.Fatal("selected profile change invalidated permanent authority", err)
	}
	guest, err := reader.Get(j.f.ctx, session.GetRequest{TenantID: j.request.TenantID, Credential: j.request.Guest})
	if err != nil || guest.Authenticated {
		t.Fatal("selected upgrade retained guest authentication", err)
	}
	fresh, err := anonymouspg.NewUpgradeServiceWithDisplayNameTransfer(j.f.pool, j.config, j.f.keys, selectedDisplayConfiguration(j))
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := fresh.Upgrade(j.f.ctx, j.request)
	if err != nil || replayed.Outcome != identity.CommitOutcomeCommitted || !replayed.Replayed || replayed.Preparation != out.Preparation || replayed.Recovery != out.Recovery || replayed.Session.Token != (session.Token{}) || replayed.CSRFToken != (session.CSRFToken{}) {
		t.Fatal("selected replay repeated transfer or redelivered", err)
	}
	// Turning selection off must still reconcile committed history, without
	// deriving a replacement name from an already erased source document.
	ordinary, err := anonymouspg.NewUpgradeService(j.f.pool, j.config, j.f.keys)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := ordinary.RecoverUpgrade(j.f.ctx, j.recovery(out))
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || !recovered.Replayed || recovered.Preparation != out.Preparation || recovered.Recovery != out.Recovery || recovered.Session.Token != (session.Token{}) || recovered.CSRFToken != (session.CSRFToken{}) {
		t.Fatal("feature-off recovery lost original selected outcome", err)
	}
	if readSelectedDisplaySnapshot(t, j) != after {
		t.Fatal("selected replay/recovery changed target again")
	}
	foreign := j.recovery(out)
	foreign.GuestCSRF, _ = session.NewCSRFToken()
	denied, err := ordinary.RecoverUpgrade(j.f.ctx, foreign)
	if err == nil || denied.Outcome == identity.CommitOutcomeCommitted || denied.Session.Token != (session.Token{}) {
		t.Fatal("selected recovery accepted foreign custody")
	}
}

func TestNativeAnonymousUpgradeSelectedDisplayNameLegacyReplayAndMigration(t *testing.T) {
	j := newNativeUpgradeJourney(t)
	j.request.Plan.Conflicts = []anonymous.Conflict{{Field: "profile.display_name", Disposition: anonymous.KeepTarget}}
	out, err := j.service.Upgrade(j.f.ctx, j.request)
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("legacy upgrade prerequisite", err)
	}
	var before, after string
	if err := j.f.pool.Raw().QueryRow(j.f.ctx, `SELECT row_to_json(u)::text FROM anonymous_store.upgrades u`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	installSelectedDisplayHistory(t, j)
	if err := j.f.pool.Raw().QueryRow(j.f.ctx, `SELECT row_to_json(u)::text FROM anonymous_store.upgrades u`).Scan(&after); err != nil || before != after {
		t.Fatal("selected suffix rewrote legacy journal", err)
	}
	selected, err := anonymouspg.NewUpgradeServiceWithDisplayNameTransfer(j.f.pool, j.config, j.f.keys, selectedDisplayConfiguration(j))
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := selected.Upgrade(j.f.ctx, j.request)
	if err != nil || replayed.Outcome != identity.CommitOutcomeCommitted || !replayed.Replayed || replayed.Preparation != out.Preparation || replayed.Recovery != out.Recovery || replayed.Session.Token != (session.Token{}) {
		t.Fatal("selected factory broke retained legacy replay", err)
	}
	for _, invalid := range []string{
		`UPDATE anonymous_store.upgrades SET merge_fields=ARRAY['identifier.email'],merge_dispositions=ARRAY[1]::smallint[]`,
		`UPDATE anonymous_store.upgrades SET merge_dispositions=ARRAY[3]::smallint[]`,
		`UPDATE anonymous_store.upgrades SET merge_fields=ARRAY['profile.display_name','profile.display_name'],merge_dispositions=ARRAY[1,2]::smallint[]`,
		`UPDATE anonymous_store.upgrades SET merge_fields=ARRAY[NULL]::text[]`,
		`UPDATE anonymous_store.upgrades SET merge_dispositions=ARRAY[]::smallint[]`,
	} {
		if _, err := j.f.pool.Raw().Exec(j.f.ctx, invalid); err == nil {
			t.Fatal("selected expansion weakened another journal constraint")
		}
	}
}

func TestNativeAnonymousUpgradeSelectedDisplayNameDenialAndRollback(t *testing.T) {
	for _, mode := range []string{"unselected", "identifier", "foreign-custody", "late-outbox"} {
		t.Run(mode, func(t *testing.T) {
			j := newSelectedDisplayJourney(t)
			before := readSelectedDisplaySnapshot(t, j)
			switch mode {
			case "unselected":
				var err error
				j.service, err = anonymouspg.NewUpgradeService(j.f.pool, j.config, j.f.keys)
				if err != nil {
					t.Fatal(err)
				}
			case "identifier":
				j.request.Plan.Conflicts = []anonymous.Conflict{{Field: "identifier.email", Disposition: anonymous.KeepSource}}
			case "foreign-custody":
				j.request.GuestCSRF, _ = session.NewCSRFToken()
			case "late-outbox":
				if _, err := j.f.pool.Raw().Exec(j.f.ctx, `CREATE SEQUENCE public.selected_fault_reached;
CREATE FUNCTION public.selected_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM identity.user_profiles WHERE name='Guest') OR
 NOT EXISTS(SELECT 1 FROM identity.anonymous_disposals WHERE purpose='identity.anonymous.upgrade') OR
 NOT EXISTS(SELECT 1 FROM session_store.anonymous_disposals WHERE purpose='identity.anonymous.upgrade') OR
 NOT EXISTS(SELECT 1 FROM anonymous_store.upgrades) OR
 NOT EXISTS(SELECT 1 FROM identity_password.reauthentication_records WHERE consumed_command_id IS NOT NULL)
 THEN RAISE EXCEPTION 'selected effects not reached'; END IF;
 PERFORM nextval('public.selected_fault_reached'); RAISE EXCEPTION 'injected required selected failure'; END $$;
CREATE TRIGGER selected_fault AFTER INSERT ON public.outbox_messages FOR EACH ROW WHEN(NEW.topic='anonymous.upgraded.v1') EXECUTE FUNCTION public.selected_fault();`); err != nil {
					t.Fatal(err)
				}
			}
			out, err := j.service.Upgrade(j.f.ctx, j.request)
			if err == nil || out.Outcome == identity.CommitOutcomeCommitted || out.Session.Token != (session.Token{}) || out.CSRFToken != (session.CSRFToken{}) {
				t.Fatal("denied/failed selected upgrade delivered authority", err, out.Outcome)
			}
			j.assertNoUpgrade(t)
			if readSelectedDisplaySnapshot(t, j) != before {
				t.Fatal("denial/late rollback changed permanent profile")
			}
			if mode == "late-outbox" {
				var hit bool
				if err := j.f.pool.Raw().QueryRow(j.f.ctx, `SELECT is_called FROM public.selected_fault_reached`).Scan(&hit); err != nil || !hit || out.Outcome != identity.CommitOutcomeNotCommitted {
					t.Fatal("rollback oracle missed actual selected effects", err)
				}
			}
		})
	}
}

func TestNativeAnonymousUpgradeSelectedDisplayNameUnknownFinalCommit(t *testing.T) {
	for _, beforeCommit := range []bool{true, false} {
		t.Run(fmt.Sprint(beforeCommit), func(t *testing.T) {
			j := newSelectedDisplayJourney(t)
			before := readSelectedDisplaySnapshot(t, j)
			fault := &anonymousCommitFault{before: beforeCommit, disposal: true}
			pool, err := database.Connect(j.f.ctx, database.Config{DSN: j.f.pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 3, Configure: func(c *database.PoolConfig) error {
				c.ConnConfig.Database = j.f.pool.Raw().Config().ConnConfig.Database
				c.ConnConfig.DialFunc = fault.dial
				return nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			if err := kernel.ResolveIssuancePrivacy(j.f.ctx, pool); err != nil {
				t.Fatal("resolve issuance privacy", err)
			}
			defer func() {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				if err := pool.Close(ctx); err != nil {
					t.Error(err)
				}
			}()
			config := j.config
			config.Guest.Coordinator.LeaseDuration = 3 * time.Second
			selected, err := anonymouspg.NewUpgradeServiceWithDisplayNameTransfer(pool, config, j.f.keys, selectedDisplayConfiguration(j))
			if err != nil {
				t.Fatal(err)
			}
			out, err := selected.Upgrade(j.f.ctx, j.request)
			var unknown identity.UnknownCommitError
			if !errors.As(err, &unknown) || unknown.CommandID != out.Recovery.CommandID || out.Outcome != identity.CommitOutcomeUnknown || !fault.hit.Load() || out.Session.Token != (session.Token{}) || out.CSRFToken != (session.CSRFToken{}) {
				t.Fatal("lost selected COMMIT did not retain original command", err, out.Outcome)
			}
			want := identity.CommitOutcomeCommitted
			if beforeCommit {
				want = identity.CommitOutcomeNotCommitted
			}
			ctx, cancel := context.WithTimeout(j.f.ctx, 5*time.Second)
			defer cancel()
			tick := time.NewTicker(25 * time.Millisecond)
			defer tick.Stop()
			for {
				recovered, recoveryErr := j.service.RecoverUpgrade(ctx, j.recovery(out))
				if recovered.Outcome == want {
					if !beforeCommit && recoveryErr != nil || !recovered.Replayed || recovered.Session.Token != (session.Token{}) || recovered.CSRFToken != (session.CSRFToken{}) || recovered.Preparation != out.Preparation || recovered.Recovery != out.Recovery {
						t.Fatal("selected unknown recovery lost custody or disclosed session", recoveryErr)
					}
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal("selected original outcome did not reconcile", recoveryErr, recovered.Outcome)
				case <-tick.C:
				}
			}
			if beforeCommit {
				j.assertNoUpgrade(t)
				if readSelectedDisplaySnapshot(t, j) != before {
					t.Fatal("uncommitted selected outcome retained a profile change")
				}
			} else {
				assertSelectedDisplayCommitted(t, j, before)
			}
		})
	}
}
