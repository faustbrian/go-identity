//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const referenceSSOPrivacyExportTest = "TestReferencePostgresEnterpriseSSOAccountPrivacyExport"

// Only SSO account capture is qualified here. The existing enterprise fixture's
// administrator/domain setup and the other 22 explicitly absent projections
// retain their existing fixture limits. This is not a full native export or a
// new public privacy admission path.
func TestReferencePostgresEnterpriseSSOAccountPrivacyExport(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, enterpriseOIDC: true, enterpriseOIDCLink: true,
	})
}

type referenceSSOPrivacyExportWitness struct {
	userVersion, credentialVersion uint64
}

func prepareReferenceSSOPrivacyExport(t *testing.T, ctx context.Context, c *reference.StoreConfiguration, deps reference.ReferenceDependencies, selected enterpriseProvisioned) *referenceSSOPrivacyExportWitness {
	t.Helper()
	if t.Name() != referenceSSOPrivacyExportTest {
		return nil
	}
	if c.EnterpriseOIDC == nil || c.PasswordSignin == nil {
		t.Fatal("SSO export requires the actual enterprise-link and password-signin owners")
	}
	// This fresh fixture has no provider account yet. Install tracking before
	// the genuine callback writer, not a positive-position backfill afterward.
	const first = 4500
	var source migrations.Source = kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}
	source = kernel.CredentialMigrationSource{Base: source, Version: 11}
	source = kernel.AccountMigrationSource{Base: source, Version: 12}
	source = kernel.PrivacyExportMigrationSource{Base: source, Version: first}
	source = kernel.PrivacyExportJobMigrationSource{Base: source, Version: first + 1}
	source = kernel.LifecyclePositionMigrationSource{Base: source, Version: first + 2}
	source = kernel.PrivacyExportFragmentMigrationSource{Base: source, Version: first + 3}
	source = kernel.PrivacyExportWorkerMigrationSource{Base: source, Version: first + 4, ValidationVersion: first + 5}
	source = kernel.OAuthAccountPrivacyExportMigrationSource{Base: source, Version: first + 6}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal("load original SSO capture histories", err)
	}
	for _, migration := range history {
		if migration.Version() >= first {
			// These are published native migrations on a disposable primary;
			// the account index's single concurrent statement stays outside SQL tx.
			if _, err := deps.PostgreSQL.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install original SSO capture history", migration.Name(), err)
			}
		}
	}
	native := *c.EnterpriseOIDC
	native.Login.Coordinator.TrackLifecyclePositions = true
	c.EnterpriseOIDC = &native
	signin := *c.PasswordSignin
	signin.Native.Coordinator.TrackLifecyclePositions = true
	c.PasswordSignin = &signin
	witness := &referenceSSOPrivacyExportWitness{}
	var accounts int
	if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT u.version,u.credential_version,
 (SELECT count(*) FROM identity.accounts a WHERE a.tenant_id=u.tenant_id AND a.user_id=u.user_id)
 FROM identity.users u WHERE u.tenant_id=$1 AND u.user_id=$2`, otpTenant, string(selected.user)).Scan(&witness.userVersion, &witness.credentialVersion, &accounts); err != nil || accounts != 0 {
		t.Fatal("SSO witness requires the original member with no seeded provider account", err)
	}
	return witness
}

func referenceSSOPrivacySuccessor(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, browser *http.Client, origin string, expected identity.UserID) organizationTestHuman {
	t.Helper()
	var flow sessionhttp.PreAuthResponse
	response := referenceLinkPOST(t, ctx, browser, origin, "/v1/session/preauth-issue", "", "", map[string]string{"method": "password"})
	err := json.NewDecoder(response.Body).Decode(&flow)
	_ = response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK || flow.FlowID == "" {
		t.Fatal("original browser could not obtain a real successor password flow", err)
	}
	var signed passwordhttp.SigninResponse
	response = referenceLinkPOST(t, ctx, browser, origin, "/v1/password/signin", "", "", map[string]any{
		"flowID": flow.FlowID, "identifier": "enterprise-member@example.invalid", "password": "synthetic-enterprise-member-password", "callbackURL": origin + "/reset",
	})
	err = json.NewDecoder(response.Body).Decode(&signed)
	_ = response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK || !signed.SignedIn || signed.CommitOutcome != "committed" || signed.SessionID == "" || response.Header.Get("X-CSRF-Token") == "" {
		t.Fatal("real post-link password signin did not commit its own session", err)
	}
	attributes, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	var cookies []*http.Cookie
	for _, cookie := range response.Cookies() {
		if cookie.Name == attributes.Name && cookie.HttpOnly && cookie.Secure && cookie.Path == "/" && cookie.Domain == "" {
			cookies = append(cookies, cookie)
		}
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	target := organizationHumanFromSession(t, ctx, sessions, cookies, response.Header.Get("X-CSRF-Token"))
	if target.user != expected || target.sessionID != signed.SessionID {
		t.Fatal("successor password signin changed the original linked subject")
	}
	return target
}

func (w *referenceSSOPrivacyExportWitness) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, features reference.FeatureSet, browser *http.Client, origin string, selected enterpriseProvisioned) {
	t.Helper()
	var aggregate, credential, frontier uint64
	if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT u.version,u.credential_version,l.position
 FROM identity.users u JOIN identity.lifecycle_positions l USING(tenant_id,user_id)
 WHERE u.tenant_id=$1 AND u.user_id=$2`, otpTenant, string(selected.user)).Scan(&aggregate, &credential, &frontier); err != nil || aggregate != w.userVersion+1 || credential != w.credentialVersion+1 || frontier == 0 {
		t.Fatal("actual SSO callback did not retain its subject-locked epoch successor and terminal cut", err)
	}
	// Read only the producer's public field allowlist from the actual writer's
	// association. No ID, provider label, owner or timestamp is seeded here.
	rows, err := deps.PostgreSQL.Raw().Query(ctx, `SELECT a.account_id,a.provider
 FROM identity.accounts a JOIN identity.account_credentials m USING(tenant_id,user_id,account_id)
 JOIN identity.credential_references c USING(tenant_id,user_id,credential_id)
 WHERE a.tenant_id=$1 AND a.user_id=$2 AND a.linked AND c.kind=3 AND c.owner='sso'
 ORDER BY a.account_id LIMIT 2`, otpTenant, string(selected.user))
	if err != nil {
		t.Fatal(err)
	}
	var accountID, provider string
	if !rows.Next() || rows.Scan(&accountID, &provider) != nil {
		rows.Close()
		t.Fatal("genuine enterprise callback produced no supported SSO-linked account")
	}
	extra, readErr := rows.Next(), rows.Err()
	rows.Close()
	wantProvider, err := ssopg.SSOOIDCAccountProviderNamespace(selected.organization, selected.provider)
	if extra || readErr != nil || err != nil || provider != wantProvider {
		t.Fatal("SSO writer produced another account or a foreign provider namespace")
	}
	if _, err := identity.ParseAccountID(accountID); err != nil {
		t.Fatal("SSO writer did not generate an opaque account ID", err)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	oldToken, err := session.ParseToken(selected.bearer.Token())
	if err != nil {
		t.Fatal("original pre-link password cookie unavailable", err)
	}
	oldCredential, err := session.NewCredential(session.CredentialCookie, oldToken)
	if err != nil {
		t.Fatal(err)
	}
	oldSession, oldErr := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: oldCredential})
	if oldErr == nil && oldSession.Authenticated && oldSession.ValidateAt(time.Now()) == nil {
		t.Fatal("SSO link incorrectly preserved the pre-link cookie's credential authority")
	}
	expected, err := json.Marshal([]struct {
		ID       string `json:"id"`
		Provider string `json:"provider"`
	}{{accountID, provider}})
	if err != nil {
		t.Fatal(err)
	}
	target := referenceSSOPrivacySuccessor(t, ctx, c, features, browser, origin, selected.user)
	if target.cookies[0].Value == selected.bearer.Token() {
		t.Fatal("real post-link password signin reused the obsolete source cookie")
	}
	token, err := session.ParseToken(target.cookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	proofCredential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: proofCredential})
	if err != nil || !observed.Authenticated || observed.ValidateAt(time.Now()) != nil {
		t.Fatal("post-link password session is not primary-current", err)
	}
	bound, err := observed.Session.Bindings()
	if err != nil || bound.UserID != selected.user || bound.Authentication.Proof.Method != "password" {
		t.Fatal("post-link source lost original subject or actual password authentication", err)
	}
	authority, err := bound.Authority.Bindings()
	if err != nil || authority.Credential.Version != credential {
		t.Fatal("post-link password session retained the obsolete credential epoch", err)
	}
	evidence, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{0xeb})
	if err != nil {
		t.Fatal(err)
	}
	// Freeze the actual SSO owner before proof. All unrelated historical
	// projection absences remain explicitly test-only, not production coverage.
	projections := []kernel.Contributor{kernel.NewSSOAccountPrivacyExportContributor()}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		if owner != "sso" {
			projections = append(projections, referenceLocalErasureAbsentProjection{owner: owner})
		}
	}
	if c.PasswordVerification == nil {
		// Borrow only the incumbent native verification configuration. Never
		// compose the detached fixture's password-change or HTTP selections.
		verification := c
		configureReferencePasswordProtection(t, &verification, origin)
		c.PasswordVerification = verification.PasswordVerification
	}
	staged := prepareReferenceStagedPrivacyExport(t, ctx, liveStores{pool: deps.PostgreSQL}, features, c, target, time.Hour,
		"synthetic-enterprise-member-password", []identity.PrivacyExportEvidenceKey{evidence}, projections)
	lease, valid := staged.Lease.Record()
	if !valid {
		t.Fatal("original staged export returned no worker custody")
	}
	cut, selectedCut := lease.Snapshot.Contributor("sso")
	if !selectedCut || cut.Checkpoint.Position < frontier || cut.ProjectionID != identity.PrivacyExportStagedSubjectV1 || lease.Job.UserID != selected.user {
		t.Fatal("original queued snapshot lost the tracked SSO account cut")
	}
	// A second genuine signin advances the live subject without obtaining a
	// second worker lease. Readback must retain the original pre-change cut.
	successor := referenceSSOPrivacySuccessor(t, ctx, c, features, browser, origin, selected.user)
	if successor.sessionID == target.sessionID {
		t.Fatal("later password signin did not create its own successor session")
	}
	var currentFrontier uint64
	if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT position FROM identity.lifecycle_positions WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(selected.user)).Scan(&currentFrontier); err != nil || currentFrontier <= cut.Checkpoint.Position {
		t.Fatal("later native signin did not advance beyond the captured SSO cut", err)
	}
	var content bytes.Buffer
	fragment, err := staged.Reader.ReadStaged(ctx, staged.Lease, "sso", uint64(len(expected)), &content)
	if err != nil || fragment.Classification != identity.PrivacyExportFragmentData || fragment.RequestedCheckpoint != cut.Checkpoint || fragment.ObservedCheckpoint != cut.Checkpoint || fragment.ContentLength != uint64(len(expected)) || fragment.ContentDigest != sha256.Sum256(expected) || !bytes.Equal(content.Bytes(), expected) {
		t.Fatal("retained encrypted SSO fragment lost the exact original opaque account allowlist", err)
	}
	if err := lease.Snapshot.ValidateFragment(fragment, content.Bytes(), uint64(len(expected))); err != nil {
		t.Fatal("opened SSO fragment did not authenticate against the original snapshot", err)
	}
	var portable []map[string]json.RawMessage
	if json.Unmarshal(content.Bytes(), &portable) != nil || len(portable) != 1 || len(portable[0]) != 2 || portable[0]["id"] == nil || portable[0]["provider"] == nil {
		t.Fatal("SSO fragment duplicated rows or included credentials, subjects, issuers or timestamps")
	}
}
