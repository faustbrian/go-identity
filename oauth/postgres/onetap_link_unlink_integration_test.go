//go:build integration

package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// oneTapLinkApplyUnlink writes an account unlink's version changes as the
// kernel's planner computes them: identity.ApplyAccountUnlink over the
// kernel's primary read gives the next user, credential, account and link
// generations, and the read-back must equal that planned mutation. A change in
// which epochs an unlink advances therefore shows up in the refusals below.
// It does not catch new effects the real unlink owner might write to other
// tables; it is not a substitute for composing that owner.
func oneTapLinkApplyUnlink(t *testing.T, f oneTapLinkCallbackFixture, account identity.AccountID) {
	t.Helper()
	ctx := f.ctx
	state, err := f.link.directory.GetAccountUnlinkState(ctx, identity.AccountUnlinkQuery{TenantID: oneTapStartTenant, UserID: oneTapLinkUser, AccountID: account})
	if err != nil {
		t.Fatal("read the unlink state", err)
	}
	// The kernel read leaves usability to the unlink owner's primary source;
	// mark the kept provider credential usable as that source would.
	for i := range state.Access.Methods {
		if state.Access.Methods[i].AccountID != account && state.Access.Methods[i].Credential.Kind == identity.CredentialProvider {
			state.Access.Methods[i].Usable = true
		}
	}
	var removed identity.Account
	for _, a := range state.Access.Accounts {
		if a.ID == account {
			removed = a
		}
	}
	change := identity.AccountUnlinkChange{TenantID: oneTapStartTenant, UserID: oneTapLinkUser, AccountID: account, ExpectedUserVersion: state.Access.User.Version,
		ExpectedAccountVersion: removed.Version, ExpectedSocialLinkVersion: state.SocialLinkVersion, ExpectedCredentialVersion: state.CredentialVersion}
	next, err := identity.ApplyAccountUnlink(state, change, time.Now().UTC())
	if err != nil {
		t.Fatal("plan the unlink", err)
	}
	for _, step := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE identity.users SET version=$3::numeric,credential_version=$4::numeric WHERE tenant_id=$1 AND user_id=$2`,
			[]any{oneTapStartTenant, oneTapLinkUser, next.Access.User.Version, next.CredentialVersion}},
		{`UPDATE identity.accounts SET version=$4::numeric,social_link_version=$5::numeric,linked=false WHERE tenant_id=$1 AND user_id=$2 AND account_id=$3 AND linked`,
			[]any{oneTapStartTenant, oneTapLinkUser, string(account), next.TombstoneVersion, next.SocialLinkVersion}},
	} {
		if tag, err := f.pool.Raw().Exec(ctx, step.sql, step.args...); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("apply the planned unlink", err)
		}
	}
	if next.InvalidatesCredential {
		if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.credential_references c SET enabled=false,version=c.version+1 FROM identity.account_credentials m
 WHERE m.tenant_id=$1 AND m.user_id=$2 AND m.account_id=$3 AND c.tenant_id=m.tenant_id AND c.user_id=m.user_id AND c.credential_id=m.credential_id`,
			oneTapStartTenant, oneTapLinkUser, string(account)); err != nil {
			t.Fatal(err)
		}
	}
	var userVersion, credentialVersion, accountVersion, socialVersion uint64
	var linked, enabled bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT u.version::bigint,u.credential_version::bigint,a.version::bigint,a.social_link_version::bigint,a.linked,
 bool_and(c.enabled) FROM identity.users u JOIN identity.accounts a USING(tenant_id,user_id) JOIN identity.account_credentials m USING(tenant_id,user_id,account_id)
 JOIN identity.credential_references c ON c.tenant_id=m.tenant_id AND c.user_id=m.user_id AND c.credential_id=m.credential_id
 WHERE u.tenant_id=$1 AND u.user_id=$2 AND a.account_id=$3 GROUP BY 1,2,3,4,5`, oneTapStartTenant, oneTapLinkUser, string(account)).
		Scan(&userVersion, &credentialVersion, &accountVersion, &socialVersion, &linked, &enabled); err != nil {
		t.Fatal(err)
	}
	if userVersion != next.Access.User.Version || credentialVersion != next.CredentialVersion || accountVersion != next.TombstoneVersion ||
		socialVersion != next.SocialLinkVersion || linked || enabled == next.InvalidatesCredential || !next.InvalidatesCredential {
		t.Fatal("the written unlink differs from the kernel's planned mutation")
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
		// A second linked account keeps a usable login method after the unlink.
		`INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled) VALUES($1,$2,'kept-credential',3,'identity/oauth',1,true)`,
		`WITH a AS (SELECT 'test-issuer'::text AS provider,'https://issuer.example'::text AS issuer,'kept-subject'::text AS subject)
INSERT INTO identity.accounts(tenant_id,user_id,account_id,provider,issuer,subject,subject_key,version,social_link_version,linked)
SELECT $1,$2,'kept-account',provider,issuer,subject,sha256(convert_to(octet_length(provider)::text||':'||provider||octet_length(issuer)::text||':'||issuer||octet_length(subject)::text||':'||subject,'UTF8')),1,1,true FROM a`,
		`INSERT INTO identity.account_credentials(tenant_id,user_id,credential_id,account_id) VALUES($1,$2,'kept-credential','kept-account')`,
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
	oneTapLinkApplyUnlink(t, f, "first-account")

	for attempt := range 2 {
		if _, err := f.completion.Link(ctx, request); err == nil {
			t.Fatal("a link flow started before the unlink completed afterwards", attempt)
		}
		var sessions int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM onetap_sessions.sessions`).Scan(&sessions); err != nil {
			t.Fatal(err)
		}
		// The callback is refused before reservation: the flow stays issued
		// and its custody stays sealed, and every retry is refused again.
		if state, erased := f.flowState(t, pending.FlowID); state != "issued" || erased ||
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
