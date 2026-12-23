//go:build integration

package postgres

import (
	"testing"
)

// oneTapLinkApplyUnlink commits the durable writes the kernel's account
// unlink makes for one linked provider account: the user's version and
// credential epoch advance, the account is unlinked with its link generation
// advanced, and its credential is disabled. Composing the full RP unlink owner
// would add nothing this proof depends on: only the advanced epochs matter.
func oneTapLinkApplyUnlink(t *testing.T, f oneTapLinkCallbackFixture, subject string) {
	t.Helper()
	for _, statement := range []string{
		`UPDATE identity.users SET version=version+1,credential_version=credential_version+1 WHERE tenant_id=$1 AND user_id=$2`,
		`UPDATE identity.accounts SET version=version+1,social_link_version=social_link_version+1,linked=false WHERE tenant_id=$1 AND user_id=$2 AND subject=$3 AND linked`,
		`UPDATE identity.credential_references c SET enabled=false,version=c.version+1 FROM identity.account_credentials m JOIN identity.accounts a USING(tenant_id,user_id,account_id)
 WHERE c.tenant_id=m.tenant_id AND c.user_id=m.user_id AND c.credential_id=m.credential_id AND a.tenant_id=$1 AND a.user_id=$2 AND a.subject=$3`,
	} {
		args := []any{oneTapStartTenant, oneTapLinkUser}
		if statement[:len("UPDATE identity.users")] != "UPDATE identity.users" {
			args = append(args, subject)
		}
		tag, err := f.pool.Raw().Exec(f.ctx, statement, args...)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("apply the account unlink", err, tag.RowsAffected())
		}
	}
}

// A link flow started before an unlink cannot complete afterwards: the unlink
// advanced the user's credential epoch, so the callback is refused with no
// link and no session, on every retry; and a new start from the same session
// is refused too.
func TestOneTapLinkUnlinkRefusesEarlierFlowsAndSessions(t *testing.T) {
	f := newOneTapLinkCallbackFixture(t)
	ctx := f.ctx
	// An existing provider account of the signed-in user, linked before the
	// session was issued, so the session stays current until the unlink.
	for _, statement := range []string{
		`INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,$2,'first-credential',3,'identity/oauth',1,true)`,
		`WITH a AS (SELECT 'test-issuer'::text AS provider,'https://issuer.example'::text AS issuer,'first-subject'::text AS subject)
INSERT INTO identity.accounts(tenant_id,user_id,account_id,provider,issuer,subject,subject_key,version,social_link_version,linked)
SELECT $1,$2,'first-account',provider,issuer,subject,sha256(convert_to(octet_length(provider)::text||':'||provider||octet_length(issuer)::text||':'||issuer||octet_length(subject)::text||':'||subject,'UTF8')),1,1,true FROM a`,
		`INSERT INTO identity.account_credentials(tenant_id,user_id,credential_id,account_id) VALUES($1,$2,'first-credential','first-account')`,
	} {
		if _, err := f.pool.Raw().Exec(ctx, statement, oneTapStartTenant, oneTapLinkUser); err != nil {
			t.Fatal("seed the existing provider account", err)
		}
	}
	pending, request := f.started(t, "link-before-unlink-pending", "second-subject")
	var sessionsBefore int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM onetap_sessions.sessions`).Scan(&sessionsBefore); err != nil {
		t.Fatal(err)
	}
	oneTapLinkApplyUnlink(t, f, "first-subject")

	for attempt := range 2 {
		if _, err := f.completion.Link(ctx, request); err == nil {
			t.Fatal("a link flow started before the unlink completed afterwards", attempt)
		}
		var sessions int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM onetap_sessions.sessions`).Scan(&sessions); err != nil {
			t.Fatal(err)
		}
		if state, erased := f.flowState(t, pending.FlowID); state == "reserved" || erased && state != "consumed" ||
			f.linked(t, oneTapLinkUser, "second-subject") != 0 || sessions != sessionsBefore {
			t.Fatal("a refused link callback left usable or partial effects", attempt, state, erased, sessions)
		}
	}

	flows, grants, linkGrants := oneTapLinkStartCounts(t, f.oneTapLinkSignedIn)
	if _, err := f.link.StartLink(ctx, f.request(t, "link-after-unlink")); err == nil {
		t.Fatal("a session whose credential epoch changed started a link")
	}
	if after, afterGrants, afterLink := oneTapLinkStartCounts(t, f.oneTapLinkSignedIn); after != flows || afterGrants != grants || afterLink != linkGrants {
		t.Fatal("a refused start left effects", after, afterGrants, afterLink)
	}
}
