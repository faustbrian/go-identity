//go:build integration

package anonymouspostgres_test

import (
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/anonymous"
	anonymouspg "github.com/faustbrian/go-identity/anonymous/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestNativeAnonymousUpgradeRetainsAllKeepTargetCollisions(t *testing.T) {
	j := newNativeUpgradeJourney(t)
	installUpgradeCollisions(t, j)
	r := j.request
	// Existing contact rows deliberately retain their legacy normalization
	// binding. KeepTarget must preserve that provenance, not reverify or import.
	for _, contact := range []struct{ kind, value string }{
		{"email", "existing@example.test"}, {"phone", "+12025550123"}, {"username", "existing-user"},
	} {
		if _, err := j.f.pool.Raw().Exec(j.f.ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at) VALUES($1,$2,$3::text,$3::text,$4,true,true,1,2,1,clock_timestamp())`, string(r.TenantID), string(upgradeTargetID), contact.kind, contact.value); err != nil {
			t.Fatal("existing target contact", err)
		}
	}
	if _, err := j.f.pool.Raw().Exec(j.f.ctx, `INSERT INTO identity.user_profiles(tenant_id,user_id,name,image) VALUES($1,$2,'Existing permanent name','')`, string(r.TenantID), string(upgradeTargetID)); err != nil {
		t.Fatal(err)
	}
	before := permanentCollisionSnapshot(t, j)
	r.Plan.Conflicts = []anonymous.Conflict{
		{Field: "profile.display_name", Disposition: anonymous.KeepTarget},
		{Field: "identifier.username", Disposition: anonymous.KeepTarget},
		{Field: "identifier.email", Disposition: anonymous.KeepTarget},
		{Field: "identifier.phone", Disposition: anonymous.KeepTarget},
	}
	out, err := j.service.Upgrade(j.f.ctx, r)
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted || out.Replayed || out.Session.Token == (session.Token{}) {
		t.Fatal("explicit target-preserving collision plan did not commit", err, out.Outcome)
	}
	if permanentCollisionSnapshot(t, j) != before {
		t.Fatal("collision policy changed permanent profile, contact or credential authority")
	}
	var fields []string
	var decisions []int16
	var proofs, uses int
	if err := j.f.pool.Raw().QueryRow(j.f.ctx, `SELECT merge_fields,merge_dispositions,
 (SELECT count(*) FROM identity_password.reauthentication_records WHERE tenant_id=$1 AND user_id=$2 AND consumed_command_id IS NOT NULL),
 (SELECT coalesce(sum(uses),0) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND purpose='identity.anonymous.upgrade')
 FROM anonymous_store.upgrades WHERE tenant_id=$1 AND target_user_id=$2`, string(r.TenantID), string(upgradeTargetID)).Scan(&fields, &decisions, &proofs, &uses); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(fields, []string{"identifier.email", "identifier.phone", "identifier.username", "profile.display_name"}) || !slices.Equal(decisions, []int16{2, 2, 2, 2}) || proofs != 1 || uses != 1 {
		t.Fatal("collision journal or one-time authority differs")
	}
	fresh, err := anonymouspg.NewUpgradeService(j.f.pool, j.config, j.f.keys)
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(r.Plan.Conflicts)
	replayed, err := fresh.Upgrade(j.f.ctx, r)
	if err != nil || replayed.Outcome != identity.CommitOutcomeCommitted || !replayed.Replayed || replayed.Preparation != out.Preparation || replayed.Recovery != out.Recovery || replayed.Session.Token != (session.Token{}) || replayed.CSRFToken != (session.CSRFToken{}) {
		t.Fatal("canonical collision replay changed outcome or redelivered", err)
	}
	recovered, err := fresh.RecoverUpgrade(j.f.ctx, j.recovery(out))
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || !recovered.Replayed || recovered.Session.Token != (session.Token{}) || recovered.CSRFToken != (session.CSRFToken{}) {
		t.Fatal("collision recovery changed outcome or redelivered", err)
	}
	if permanentCollisionSnapshot(t, j) != before {
		t.Fatal("replay or recovery changed permanent target")
	}
	changed := r
	changed.Plan.Conflicts = slices.Clone(r.Plan.Conflicts[:3])
	denied, err := fresh.Upgrade(j.f.ctx, changed)
	if err == nil || denied.Session.Token != (session.Token{}) || denied.CSRFToken != (session.CSRFToken{}) {
		t.Fatal("same-key retry accepted changed collision scope", err)
	}
	var grants, consumed int
	if err := j.f.pool.Raw().QueryRow(j.f.ctx, `SELECT count(*),coalesce(sum(uses),0) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND purpose='identity.anonymous.upgrade'`, string(r.TenantID)).Scan(&grants, &consumed); err != nil || grants != 1 || consumed != 1 {
		t.Fatal("collision retry or recovery duplicated original grant", err)
	}
}

func TestNativeAnonymousUpgradeCollisionDenialDoesNotIssueAuthority(t *testing.T) {
	for _, decision := range []anonymous.Conflict{
		{Field: "identifier.email", Disposition: anonymous.KeepSource},
		{Field: "identifier.phone", Disposition: anonymous.Merge},
		{Field: "identifier.username", Disposition: anonymous.Reject},
		{Field: "application.cart", Disposition: anonymous.KeepTarget},
	} {
		t.Run(decision.Field, func(t *testing.T) {
			j := newNativeUpgradeJourney(t)
			installUpgradeCollisions(t, j)
			r := j.request
			r.Plan.Conflicts = []anonymous.Conflict{decision}
			out, err := j.service.Upgrade(j.f.ctx, r)
			if err == nil || out.Outcome == identity.CommitOutcomeCommitted || out.Session.Token != (session.Token{}) {
				t.Fatal("unsupported collision issued authority", err)
			}
			j.assertNoUpgrade(t)
			var issued int
			if err := j.f.pool.Raw().QueryRow(j.f.ctx, `SELECT count(*) FROM public.capability_identity_one_use WHERE purpose='identity.anonymous.upgrade'`).Scan(&issued); err != nil || issued != 0 {
				t.Fatal("denied plan issued a capability", err)
			}
		})
	}
}

func TestUpgradeCollisionSuffixPreservesExistingJournalAndConstraints(t *testing.T) {
	j := newNativeUpgradeJourney(t)
	r := j.request
	r.Plan.Conflicts = []anonymous.Conflict{{Field: "profile.display_name", Disposition: anonymous.KeepTarget}}
	out, err := j.service.Upgrade(j.f.ctx, r)
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("legacy profile prerequisite", err)
	}
	var before string
	if err := j.f.pool.Raw().QueryRow(j.f.ctx, `SELECT row_to_json(u)::text FROM anonymous_store.upgrades u`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	installUpgradeCollisions(t, j)
	var after string
	if err := j.f.pool.Raw().QueryRow(j.f.ctx, `SELECT row_to_json(u)::text FROM anonymous_store.upgrades u`).Scan(&after); err != nil || before != after {
		t.Fatal("suffix changed historical journal", err)
	}
	replayed, err := j.service.Upgrade(j.f.ctx, r)
	if err != nil || replayed.Outcome != identity.CommitOutcomeCommitted || !replayed.Replayed || replayed.Session.Token != (session.Token{}) {
		t.Fatal("suffix broke old-plan replay", err)
	}
	for _, test := range []struct{ name, sql string }{
		{"duplicate", `UPDATE anonymous_store.upgrades SET merge_fields=ARRAY['identifier.email','identifier.email'],merge_dispositions=ARRAY[2,2]::smallint[]`},
		{"unordered", `UPDATE anonymous_store.upgrades SET merge_fields=ARRAY['profile.display_name','identifier.email'],merge_dispositions=ARRAY[2,2]::smallint[]`},
		{"transfer", `UPDATE anonymous_store.upgrades SET merge_dispositions=ARRAY[1]::smallint[]`},
		{"unknown", `UPDATE anonymous_store.upgrades SET merge_fields=ARRAY['application.cart']`},
		{"self-target", `UPDATE anonymous_store.upgrades SET target_user_id=user_id`},
		{"version", `UPDATE anonymous_store.upgrades SET after_version=before_version`},
		{"expiry", `UPDATE anonymous_store.upgrades SET expires_at=created_at`},
		{"null", `UPDATE anonymous_store.upgrades SET merge_fields=ARRAY[NULL]::text[]`},
		{"count", `UPDATE anonymous_store.upgrades SET merge_dispositions=ARRAY[]::smallint[]`},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := j.f.pool.Raw().Exec(j.f.ctx, test.sql); err == nil {
				t.Fatal("journal constraint accepted invalid transition")
			}
		})
	}
}

func permanentCollisionSnapshot(t *testing.T, j nativeUpgradeJourney) string {
	t.Helper()
	var snapshot string
	if err := j.f.pool.Raw().QueryRow(j.f.ctx, `SELECT jsonb_build_array(
 (SELECT to_jsonb(u) FROM identity.users u WHERE tenant_id=$1 AND user_id=$2),
 (SELECT jsonb_agg(to_jsonb(i) ORDER BY identifier_id) FROM identity.identifiers i WHERE tenant_id=$1 AND user_id=$2),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY credential_id) FROM identity.credential_references c WHERE tenant_id=$1 AND user_id=$2),
 (SELECT to_jsonb(p) FROM identity.user_profiles p WHERE tenant_id=$1 AND user_id=$2)
 )::text`, string(j.request.TenantID), string(upgradeTargetID)).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func installUpgradeCollisions(t *testing.T, j nativeUpgradeJourney) {
	t.Helper()
	steps, err := (anonymouspg.UpgradeCollisionMigrationSource{Schema: "anonymous_store", Version: 73}).Load(j.f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps {
		if _, err := j.f.pool.Raw().Exec(j.f.ctx, step.UpSQL()); err != nil {
			t.Fatal("install collision suffix", err)
		}
	}
}
