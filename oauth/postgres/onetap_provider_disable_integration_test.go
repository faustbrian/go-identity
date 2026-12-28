//go:build integration

package postgres

import (
	"net/netip"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/oauth/onetap"
)

func TestOneTapProviderDisableFencesOriginalConnectionEpoch(t *testing.T) {
	ctx, pool, legacy, _, completionConfig, signing, config := oneTapNativeCallbackFixtureWithStart(t, true)
	history, err := (ProviderAuthorityMigrationSource{Schema: config.Schema, Version: 90}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := (ProviderAuthorityOneTapProfileMigrationSource{Schema: config.Schema, Version: 92, ValidationVersion: 93}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range append(history, claim...) {
		if _, err := pool.Raw().Exec(ctx, m.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	authority, err := NewProviderAuthority(pool, config.Schema, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	operator, err := NewProviderAuthorityOperator(authority, config.Issuance.ActorID)
	if err != nil {
		t.Fatal(err)
	}
	key := ProviderAuthorityKey{TenantID: config.TenantID, ProviderID: config.Provider.ID()}
	change := ProviderAuthorityChange{Key: key, Next: ProviderAuthorityState{Version: 11, ProfileVersion: config.Provider.Profile().Version, Enabled: true}, CommandID: providerAuthorityCommand(t)}
	if _, err := operator.Apply(ctx, change); err != nil {
		t.Fatal(err)
	}
	config.ProviderAuthority, err = NewOneTapProviderAuthority(authority, key, change.Next.Version)
	if err != nil {
		t.Fatal(err)
	}
	start, err := NewAssertionOneTapStartService(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	completion, err := NewAssertionOneTapCompletionService(start, completionConfig)
	if err != nil {
		t.Fatal(err)
	}
	*config.ProviderAuthority = OneTapProviderAuthority{}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.accounts SET provider=$2::text,issuer=$3::text,subject=$4::text,subject_key=sha256(convert_to(octet_length($2::text)::text||':'||$2::text||octet_length($3::text)::text||':'||$3::text||octet_length($4::text)::text||':'||$4::text,'UTF8')) WHERE tenant_id=$1 AND account_id='google-account'`, config.TenantID, "test-issuer", "https://issuer.example", "stable-generic-subject"); err != nil {
		t.Fatal(err)
	}
	issue := func(key string) OneTapAssertionCallbackRequest {
		t.Helper()
		_, request := oneTapStartIntegrationRequest(t, key)
		result, err := start.Start(ctx, request)
		flow, ok := result.Browser()
		if err != nil || !ok {
			t.Fatal("registered current epoch did not issue", err)
		}
		wire, err := flow.Token.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		return OneTapAssertionCallbackRequest{FlowID: flow.FlowID, FlowCookie: auth.NewBearerCredential(wire), Network: netip.MustParseAddr("192.0.2.19"), Device: "trusted-onetap-browser", Callback: onetap.AssertionCallback{Origin: flow.Origin, CSRFCookies: []string{"browser-csrf"}, CSRFBody: []string{"browser-csrf"}, Assertion: oauth.SignedAssertion{IDToken: oneTapGenericAssertion(t, signing, flow)}}}
	}
	happy := issue("selected-provider-happy")
	result, err := completion.AssertionCallback(ctx, happy)
	if err != nil || result.Session.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("registered current epoch did not authenticate", err)
	}
	pending := issue("selected-provider-pending")
	change.ExpectedVersion, change.Next.Version, change.Next.Enabled, change.CommandID = 11, 12, false, providerAuthorityCommand(t)
	if _, err := operator.Apply(ctx, change); err != nil {
		t.Fatal(err)
	}
	denied, err := completion.AssertionCallback(ctx, pending)
	if err == nil {
		t.Fatal("disabled provider authenticated original flow")
	}
	oneTapNativeCallbackNoDelivery(t, denied)
	_, request := oneTapStartIntegrationRequest(t, "disabled-provider-start")
	started, err := start.Start(ctx, request)
	if _, ok := started.Browser(); err == nil || ok {
		t.Fatal("disabled provider issued new flow")
	}
	change.ExpectedVersion, change.Next.Version, change.Next.Enabled, change.CommandID = 12, 13, true, providerAuthorityCommand(t)
	if _, err := operator.Apply(ctx, change); err != nil {
		t.Fatal(err)
	}
	denied, err = completion.AssertionCallback(ctx, pending)
	if err == nil {
		t.Fatal("re-enabled provider resurrected stale original epoch")
	}
	oneTapNativeCallbackNoDelivery(t, denied)
	var sessions int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM onetap_sessions.session_issuances WHERE tenant_id=$1 AND purpose='identity.oauth.onetap-callback'`, config.TenantID).Scan(&sessions); err != nil || sessions != 1 {
		t.Fatal("disabled or stale callback changed session effects", sessions, err)
	}
	_, request = oneTapStartIntegrationRequest(t, "stale-provider-start")
	started, err = start.Start(ctx, request)
	if _, ok := started.Browser(); err == nil || ok {
		t.Fatal("stale deployment issued under newer epoch")
	}
	_, request = oneTapStartIntegrationRequest(t, "unselected-provider-default")
	started, err = legacy.Start(ctx, request)
	if _, ok := started.Browser(); err != nil || !ok {
		t.Fatal("opt-in provider authority changed default profile", err)
	}
}
