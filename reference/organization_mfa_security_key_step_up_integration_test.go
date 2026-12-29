//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"

	proofauth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	webauthn "github.com/faustbrian/go-webauthn"
)

// TestReferencePostgresOrganizationSecurityKeyStepUpHTTPS proves the
// security-key step-up for organization owner actions over HTTPS. An owner
// whose session completed with a security key takes an action- and
// organization-bound proof from the step-up arms of the security-key
// assertion routes, and:
//   - another organization's action refuses the proof, which stays unused;
//   - the proof archives its own organization and is consumed exactly once;
//   - a factor generation change before consumption refuses the restore,
//     leaving its proof unused, and the restore succeeds once it is current.
func TestReferencePostgresOrganizationSecurityKeyStepUpHTTPS(t *testing.T) {
	p := &referenceSecurityKeyAssertionFixture{organizationStepUp: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, securityKeyAssertion: p, organization: true}, true)
	if !p.organizationStepUpProven {
		t.Fatal("the security-key step-up organization journey was not reached")
	}
}

// TestReferencePostgresOrganizationSecurityKeyStepUpDeletionHTTPS proves
// organization deletion by a security-key session: the owner archives,
// retains the plan and admits the deletion with organization-bound
// security-key step-ups over HTTPS, a password proof is refused for that
// owner, and the deletion closes.
func TestReferencePostgresOrganizationSecurityKeyStepUpDeletionHTTPS(t *testing.T) {
	p := &referenceSecurityKeyAssertionFixture{organizationStepUp: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, securityKeyAssertion: p, organization: true, organizationDeletion: true}, true)
	if !p.organizationStepUpProven {
		t.Fatal("the security-key step-up deletion journey was not reached")
	}
}

// TestReferencePostgresOrganizationSecurityKeyStepUpAdminResetHTTPS proves
// that removing a confirmed security key through its native path, the
// two-person administrative MFA reset, leaves a proof the key issued before
// removal unusable: the owner's archive answers 403 and leaves it unused.
// The reset also fences the owner's session, so this is the end-to-end
// outcome; the stale-restore row proves the proof-side refusal.
func TestReferencePostgresOrganizationSecurityKeyStepUpAdminResetHTTPS(t *testing.T) {
	p := &referenceSecurityKeyAssertionFixture{organizationStepUp: true, adminReset: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, mfaEnrollment: true, activeStepUp: true, securityKeyAssertion: p, organization: true}, true)
	if !p.organizationStepUpProven {
		t.Fatal("the security-key admin reset journey was not reached")
	}
}

// configureReferenceOrganizationSecurityKeyStepUp selects the security-key
// step-up for archive and restore, its HTTP arms and the owner profiles:
// the action audiences are the step-up's own, which its proofs carry.
// Single-factor owners keep password proofs for the same actions.
func configureReferenceOrganizationSecurityKeyStepUp(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	if c.SecurityKeys == nil || c.Organization == nil || c.PasswordVerification == nil {
		t.Fatal("the security-key step-up needs security keys, organizations and password verification")
	}
	host, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	actions := []proofauth.Purpose{proofauth.Purpose(organization.Archive), proofauth.Purpose(organization.Restore), proofauth.Purpose(organization.OwnerTransfer)}
	if c.Organization.Deletion != nil {
		actions = append(actions, proofauth.Purpose(organization.Delete))
	}
	audience := "reference-organization-security-key"
	if c.MFAEnrollment != nil && c.MFAEnrollment.ActiveStepUp != nil {
		// A graph that also composes the TOTP step-up gives it the same
		// owner actions, and both step-ups one audience, which the actions'
		// shared profiles require.
		audience = c.MFAEnrollment.ActiveStepUp.Audience
		c.MFAEnrollment.ActiveStepUp.OrganizationActions = slices.Clone(actions)
	}
	selectReferenceSecurityKeyStepUp(t, c, host, origin, actions, audience)
	primary := func(op organization.Operation) passwordpg.ActionPrimaryConfig {
		return passwordpg.ActionPrimaryConfig{Action: string(op), Audience: audience, MaximumAge: 2 * time.Minute, Transport: session.CredentialBearer}
	}
	c.Organization.Lifecycle = &reference.OrganizationLifecycleConfiguration{Archive: primary(organization.Archive), Restore: primary(organization.Restore)}
	c.Organization.OwnerTransfer = &reference.OrganizationOwnerTransferConfiguration{Primary: primary(organization.OwnerTransfer)}
	c.HTTPOrganization.Archive, c.HTTPOrganization.Restore, c.HTTPOrganization.OwnerTransfer = true, true, true
	if d := c.Organization.Deletion; d != nil {
		// Deletion joins the owner actions: the owner deletes with a
		// delete-bound security-key step-up under the same audience.
		deletion := *d
		deletion.Primary.Audience, deletion.Profile.ProofAudience = audience, audience
		c.Organization.Deletion = &deletion
	}
	targets := slices.DeleteFunc(slices.Clone(c.PasswordVerification.Native.Targets), func(target passwordpg.ReauthenticationTarget) bool {
		return slices.Contains(actions, proofauth.Purpose(target.Action))
	})
	for _, action := range actions {
		targets = append(targets, passwordpg.ReauthenticationTarget{Purpose: "identity.password.verify", Action: string(action), Audience: audience})
	}
	c.PasswordVerification.Native.Targets = targets
}

// proveReferenceOrganizationSecurityKeyStepUp runs the step-up journey on
// the security-key completed session: cookies and its synchronizer for the
// step-up arms, the same token as bearer for the organization actions.
func proveReferenceOrganizationSecurityKeyStepUp(t *testing.T, ctx context.Context, f liveStores, config reference.StoreConfiguration, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, client *http.Client, base, origin string, user identity.UserID, issued []*http.Cookie, csrf string, signer *ecdsa.PrivateKey, credential []byte, adminReset *referenceAdminMFARecoveryIssuePolicy) {
	t.Helper()
	host, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	var sessionCookie *http.Cookie
	for _, cookie := range issued {
		if cookie.HttpOnly {
			sessionCookie = cookie
		}
	}
	if sessionCookie == nil || csrf == "" {
		t.Fatal("the security-key session has no cookie or synchronizer")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	owner := organizationHumanFromSession(t, ctx, sessions, []*http.Cookie{sessionCookie}, csrf)
	if owner.user != user {
		t.Fatal("the security-key session belongs to another user")
	}
	post := func(path string, headers map[string]string, body any, cookies bool) (int, map[string]json.RawMessage) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		for name, value := range headers {
			r.Header.Set(name, value)
		}
		if cookies {
			r.AddCookie(sessionCookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		out, readErr := io.ReadAll(io.LimitReader(response.Body, 300001))
		if readErr != nil || response.Body.Close() != nil || len(out) > 300000 || len(response.Cookies()) != 0 {
			t.Fatal("step-up response custody", path)
		}
		var decoded map[string]json.RawMessage
		_ = json.Unmarshal(out, &decoded)
		return response.StatusCode, decoded
	}
	counter := uint32(1000)
	// stepUp takes one action- and organization-bound proof through the
	// real step-up arms: options, a genuine user-verified assertion, verify.
	stepUp := func(action organization.Operation, org organization.ID, key string) string {
		t.Helper()
		stepUpHeaders := map[string]string{"Origin": origin, "X-CSRF-Token": csrf, "X-MFA-Variant": "step-up"}
		optionsHeaders := map[string]string{"Idempotency-Key": key}
		for name, value := range stepUpHeaders {
			optionsHeaders[name] = value
		}
		code, options := post("/v1/mfa/security-key-assert-options", optionsHeaders, map[string]any{"purpose": string(action), "organizationID": string(org)}, true)
		var command string
		var delivered struct {
			PublicKey struct {
				Challenge        string `json:"challenge"`
				AllowCredentials []struct {
					ID string `json:"id"`
				} `json:"allowCredentials"`
			} `json:"publicKey"`
		}
		if code != http.StatusOK || json.Unmarshal(options["commandID"], &command) != nil || json.Unmarshal(options["options"], &delivered) != nil || delivered.PublicKey.Challenge == "" ||
			len(delivered.PublicKey.AllowCredentials) != 1 || delivered.PublicKey.AllowCredentials[0].ID != base64.RawURLEncoding.EncodeToString(credential) {
			t.Fatal("the step-up options arm did not bind the confirmed key", action, code, options["error"])
		}
		counter++
		verifyCommand, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		assertion := referenceSecurityKeyAssertion(t, signer, credential, referenceSecurityKeyHandle(user), delivered.PublicKey.Challenge, origin, host.Hostname(), counter)
		code, verified := post("/v1/mfa/security-key-assert-verify", stepUpHeaders, map[string]any{"commandID": string(verifyCommand), "optionsCommandID": command, "response": json.RawMessage(assertion), "purpose": string(action), "organizationID": string(org)}, true)
		var proof string
		if code != http.StatusOK || json.Unmarshal(verified["proofID"], &proof) != nil || proof != string(verifyCommand) {
			t.Fatal("the step-up verify arm did not issue an action-bound proof", action, code, verified["error"])
		}
		return proof
	}
	if config.Organization.Deletion != nil {
		// The deletion graph proves deletion alone, with three step-ups:
		// archive, the plan and the admission. Like the OTP deletion graph
		// it leaves the non-enrolled owner's password deletion to the TOTP
		// deletion graph, within the signup budget.
		steps := 0
		proveReferenceOrganizationFactorDeletion(t, ctx, f, features, workers, client, base, origin, messages, config, owner, func(op organization.Operation, org organization.ID) string {
			steps++
			return stepUp(op, org, "org-security-key-deletion-"+strconv.Itoa(steps))
		}, "security key", false)
		if steps != 3 {
			t.Fatal("unexpected security-key deletion step-ups", steps)
		}
		return
	}
	mutate := func(path string, body map[string]any, key string) (int, organizationhttp.MutationResponse) {
		t.Helper()
		code, raw := post(path, map[string]string{"Authorization": "Bearer " + owner.auth.Bearer.Token(), "Idempotency-Key": key}, body, false)
		wire, err := json.Marshal(raw)
		if err != nil {
			t.Fatal(err)
		}
		var projection organizationhttp.MutationResponse
		if json.Unmarshal(wire, &projection) != nil {
			t.Fatal("organization mutation schema", code)
		}
		return code, projection
	}
	create := func(name, slug string) organizationhttp.MutationResponse {
		t.Helper()
		code, created := mutate("/v1/organization/create", map[string]any{"name": name, "slug": slug}, "org-security-key-create-"+slug)
		if code != http.StatusOK || !created.Committed {
			t.Fatal("a password/security-key owner could not create an organization", code, created.Error)
		}
		return created
	}
	used := func(proof string) int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_mfa.security_key_factor_verifications WHERE proof_id=$1 AND used_command_id IS NOT NULL`, proof).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if adminReset != nil {
		proveReferenceOrganizationSecurityKeyAdminReset(t, ctx, f, config, features, workers, messages, client, base, origin, user, credential, adminReset, stepUp, used,
			func(org organization.ID, version uint64, proof, key string) (int, organizationhttp.MutationResponse) {
				return mutate("/v1/organization/archive", map[string]any{"organizationID": org, "organizationVersion": version, "reason": "operator-request", "proofID": proof}, key)
			}, create, mutate)
		return
	}
	a := create("Security Key Owner A", "security-key-owner-a")
	b := create("Security Key Owner B", "security-key-owner-b")
	lifecycle := func(op organization.Operation, org organization.ID, version uint64, proof, key string) (int, organizationhttp.MutationResponse) {
		return mutate("/v1/organization/"+map[organization.Operation]string{organization.Archive: "archive", organization.Restore: "restore"}[op], map[string]any{"organizationID": org, "organizationVersion": version, "reason": "operator-request", "proofID": proof}, key)
	}
	archiveProof := stepUp(organization.Archive, a.OrganizationID, "org-security-key-archive")
	// Wrong organization: the proof is bound to A, so B's archive refuses
	// it and the proof stays unused. B is otherwise archivable by this
	// owner at this version (the control at the end archives it with its
	// own proof) and A then accepts this same proof, so the only refusing
	// input is the organization the proof is bound to: the mfa/postgres
	// organization binding inside the action Work.
	if code, out := lifecycle(organization.Archive, b.OrganizationID, b.AfterVersion, archiveProof, "org-security-key-archive-other"); code != http.StatusForbidden || out.Committed {
		t.Fatal("a security-key proof for another organization was accepted", code, out.Error)
	}
	if used(archiveProof) != 0 {
		t.Fatal("a refused organization consumed the security-key proof")
	}
	// Consumed once: A's archive consumes it, a same-key replay answers the
	// same result, and the spent proof restores nothing.
	code, archived := lifecycle(organization.Archive, a.OrganizationID, a.AfterVersion, archiveProof, "org-security-key-archive-own")
	if code != http.StatusOK || !archived.Committed || archived.AfterVersion != a.AfterVersion+1 {
		t.Fatal("a security-key enrolled owner could not archive with its bound proof", code, archived.Error)
	}
	if code, again := lifecycle(organization.Archive, a.OrganizationID, a.AfterVersion, archiveProof, "org-security-key-archive-own"); code != http.StatusOK || !reflect.DeepEqual(again, archived) {
		t.Fatal("the archive's same-key replay changed", code, again.Error)
	}
	if used(archiveProof) != 1 {
		t.Fatal("the archive did not consume its security-key proof exactly once")
	}
	if code, out := lifecycle(organization.Restore, a.OrganizationID, archived.AfterVersion, archiveProof, "org-security-key-restore-spent"); code == http.StatusOK || out.Committed {
		t.Fatal("a spent archive proof restored the organization", code)
	}
	// Key disabled before consumption: the account factor generation moves
	// after issuance, so the restore refuses the proof and leaves it unused.
	restoreProof := stepUp(organization.Restore, a.OrganizationID, "org-security-key-restore")
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	code, stale := lifecycle(organization.Restore, a.OrganizationID, archived.AfterVersion, restoreProof, "org-security-key-restore-stale")
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version-1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	if code != http.StatusForbidden || stale.Committed || used(restoreProof) != 0 {
		t.Fatal("a proof of a changed factor generation restored the organization or was consumed", code)
	}
	code, restored := lifecycle(organization.Restore, a.OrganizationID, archived.AfterVersion, restoreProof, "org-security-key-restore-current")
	if code != http.StatusOK || !restored.Committed || used(restoreProof) != 1 {
		t.Fatal("the current restore proof was not consumed once", code, restored.Error)
	}
	// Control for the wrong-organization row: B, unchanged since it refused
	// A's proof, archives with a proof bound to B.
	otherProof := stepUp(organization.Archive, b.OrganizationID, "org-security-key-archive-b")
	if code, out := lifecycle(organization.Archive, b.OrganizationID, b.AfterVersion, otherProof, "org-security-key-archive-b-own"); code != http.StatusOK || !out.Committed || used(otherProof) != 1 {
		t.Fatal("B could not archive with its own proof, so its refusal of A's proof was not the binding", code, out.Error)
	}
	// Owner transfer: the owner hands A to a member with a transfer-bound
	// proof for A, consumed once; a proof for B transfers nothing.
	transport := *client
	transport.Jar = nil
	member := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "org-security-key-member")
	code, added := mutate("/v1/organization/member/add", map[string]any{"organizationID": a.OrganizationID, "userID": member.user, "role": string(organization.RoleMember), "organizationVersion": restored.AfterVersion, "memberVersion": 0}, "org-security-key-member-add")
	if code != http.StatusOK || !added.Committed {
		t.Fatal("the security-key owner could not add a member", code, added.Error)
	}
	var ownerVersion, memberVersion uint64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT version FROM organization.memberships WHERE organization_id=$1 AND user_id=$2),(SELECT version FROM organization.memberships WHERE organization_id=$1 AND user_id=$3)`, string(a.OrganizationID), string(user), string(member.user)).Scan(&ownerVersion, &memberVersion); err != nil {
		t.Fatal("read membership versions", err)
	}
	transfer := func(proof, key string) (int, organizationhttp.MutationResponse) {
		return mutate("/v1/organization/owner-transfer", map[string]any{"organizationID": a.OrganizationID, "targetUserID": member.user, "organizationVersion": added.AfterVersion, "sourceVersion": ownerVersion, "targetVersion": memberVersion, "proofID": proof}, key)
	}
	foreignTransfer := stepUp(organization.OwnerTransfer, b.OrganizationID, "org-security-key-transfer-b")
	if code, out := transfer(foreignTransfer, "org-security-key-transfer-foreign"); code != http.StatusForbidden || out.Committed || used(foreignTransfer) != 0 {
		t.Fatal("a transfer proof for another organization moved A's ownership or was consumed", code)
	}
	transferProof := stepUp(organization.OwnerTransfer, a.OrganizationID, "org-security-key-transfer")
	code, transferred := transfer(transferProof, "org-security-key-transfer-own")
	if code != http.StatusOK || !transferred.Committed || used(transferProof) != 1 {
		t.Fatal("the security-key owner could not transfer ownership with its bound proof", code, transferred.Error)
	}
	if code, again := transfer(transferProof, "org-security-key-transfer-own"); code != http.StatusOK || !reflect.DeepEqual(again, transferred) {
		t.Fatal("the transfer's same-key replay changed", code, again.Error)
	}
	var ownerRole, memberRole string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT role FROM organization.memberships WHERE organization_id=$1 AND user_id=$2),(SELECT role FROM organization.memberships WHERE organization_id=$1 AND user_id=$3)`, string(a.OrganizationID), string(user), string(member.user)).Scan(&ownerRole, &memberRole); err != nil || ownerRole != "member" || memberRole != "owner" {
		t.Fatal("ownership did not move", ownerRole, memberRole, err)
	}
}

// proveReferenceOrganizationSecurityKeyAdminReset issues an archive proof,
// removes the confirmed key through the native two-person administrative
// MFA reset, and shows the archive refuses the proof with 403 and leaves it
// unused. The administrator and approver are genuine humans through MFA.
func proveReferenceOrganizationSecurityKeyAdminReset(t *testing.T, ctx context.Context, f liveStores, config reference.StoreConfiguration, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, client *http.Client, base, origin string, user identity.UserID, credential []byte,
	policy *referenceAdminMFARecoveryIssuePolicy, stepUp func(organization.Operation, organization.ID, string) string, used func(string) int,
	archive func(organization.ID, uint64, string, string) (int, organizationhttp.MutationResponse), create func(string, string) organizationhttp.MutationResponse,
	mutate func(string, map[string]any, string) (int, organizationhttp.MutationResponse)) {
	t.Helper()
	reset, err := features.AdminMFAReset()
	if err != nil {
		t.Fatal("selected native reset unavailable", err)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	org := create("Security Key Reset Organization", "security-key-reset")
	proof := stepUp(organization.Archive, org.OrganizationID, "org-security-key-reset-archive")
	transport := *client
	transport.Jar = nil
	administratorCookies, administratorCSRF := referenceAdminThroughMFA(t, ctx, &transport, base, origin, features, workers, messages, "sk-reset-administrator", "synthetic-registration-password", nil, nil)
	approverCookies, approverCSRF := referenceAdminThroughMFA(t, ctx, &transport, base, origin, features, workers, messages, "sk-reset-approver", "synthetic-registration-password", nil, nil)
	administrator := organizationHumanFromSession(t, ctx, sessions, administratorCookies, administratorCSRF)
	approver := organizationHumanFromSession(t, ctx, sessions, approverCookies, approverCSRF)
	if administrator.user == approver.user || administrator.user == user || approver.user == user {
		t.Fatal("the reset needs an independent administrator and approver")
	}
	policy.administrator, policy.approver, policy.target = administrator.user, approver.user, user
	request := func(cookies []*http.Cookie, rawCSRF string) (session.GetRequest, session.CSRFToken) {
		t.Helper()
		token, err := session.ParseToken(cookies[0].Value)
		if err != nil {
			t.Fatal("parse native cookie")
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal("retain native credential")
		}
		csrf, err := session.ParseCSRFToken(rawCSRF)
		if err != nil {
			t.Fatal("parse native synchronizer")
		}
		return session.GetRequest{TenantID: otpTenant, Credential: credential}, csrf
	}
	administratorRequest, administratorSync := request(administratorCookies, administratorCSRF)
	approverRequest, approverSync := request(approverCookies, approverCSRF)
	key := func(text string) identity.IdempotencyKey {
		t.Helper()
		key, err := identity.NewIdempotencyKey([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	var identifier identity.IdentifierID
	var factorWire, identifierWire, verificationWire, userAuthorityWire, identifierAuthorityWire, credentialAuthorityWire string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT i.identifier_id,a.version::text,i.version::text,i.verification_version::text,u.authority_version::text,u.identifier_version::text,u.credential_version::text
FROM identity_mfa.factor_authorities a JOIN identity.users u USING(tenant_id,user_id)
JOIN identity.identifiers i USING(tenant_id,user_id)
WHERE a.tenant_id=$1 AND a.user_id=$2 AND i.kind='email' AND i.verified AND i.verification_state=2`,
		otpTenant, string(user)).Scan(&identifier, &factorWire, &identifierWire, &verificationWire, &userAuthorityWire, &identifierAuthorityWire, &credentialAuthorityWire); err != nil {
		t.Fatal("observe the key owner's factor and verified channel authority", err)
	}
	version := func(value string) uint64 { return parseReferenceAdminMFARecoveryVersion(t, value) }
	factorVersion := version(factorWire)
	recovery, err := kernel.NewAdminMFAResetRecoveryChannel(otpTenant, user, kernel.VerifiedIdentifierAdmission{
		IdentifierID: identifier, Kind: identity.IdentifierEmail, IdentifierVersion: version(identifierWire), VerificationVersion: version(verificationWire),
		User: kernel.UserAuthorityAdmission{UserAuthorityVersion: version(userAuthorityWire), IdentifierAuthorityVersion: version(identifierAuthorityWire), CredentialAuthorityVersion: version(credentialAuthorityWire)},
	})
	if err != nil {
		t.Fatal("select the verified recovery channel", err)
	}
	intent, err := mfa.NewAdminMFAResetIntent(mfa.AdminMFAResetIntentSpec{
		TenantID: otpTenant, UserID: user, AdministratorID: identity.ActorID(administrator.user), ApproverID: identity.ActorID(approver.user),
		Target: mfa.AllFactors, ExpectedAuthorityVersion: factorVersion, Reason: "independently approved security-key removal",
	})
	if err != nil {
		t.Fatal(err)
	}
	waitReferenceAdminMFARecoveryIssueSetupBudget(t, ctx, config)
	approval, err := reset.Capture(ctx, approverRequest, approverSync, key("sk-reset-approval"), intent)
	if err != nil {
		t.Fatal("capture the independent reset approval", err)
	}
	var keyVersion int
	host, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.pool.Raw().QueryRow(ctx, `SELECT version::integer FROM webauthn.credentials WHERE rp_id=$1 AND credential_id=$2`, host.Hostname(), credential).Scan(&keyVersion); err != nil {
		t.Fatal("read the key's credential version", err)
	}
	result, err := reset.Execute(ctx, administratorRequest, administratorSync, key("sk-reset"), intent, approval, recovery)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.AuthorityVersion != factorVersion+1 {
		t.Fatal("the native reset did not remove the key", err)
	}
	requireReferenceSecurityKeyResetFor(t, ctx, f, user, credential, result.CommandID, host.Hostname(), keyVersion+1)
	// The reset moves the factor authority, which fences the owner's
	// security-key session too: a proof-free organization call with the same
	// bearer is refused. So this row proves the end-to-end outcome (after
	// removal the owner can use neither the session nor the proof), not that
	// the proof alone refuses; the stale-restore row in the organization
	// journey proves the proof-side refusal on a live session.
	if code, control := mutate("/v1/organization/create", map[string]any{"name": "Security Key Reset Control", "slug": "security-key-reset-control"}, "org-security-key-reset-control"); code != http.StatusForbidden || control.Committed {
		t.Fatal("the reset left the removed key's session authenticated", code)
	}
	if code, out := archive(org.OrganizationID, org.AfterVersion, proof, "org-security-key-reset-archive-removed"); code != http.StatusForbidden || out.Committed || used(proof) != 0 {
		t.Fatal("a proof of a removed security key archived the organization or was consumed", code, out.Error)
	}
}

// selectReferenceSecurityKeyStepUp selects the security-key step-up for
// actions under audience, with its HTTPS arms: fixed request, challenge,
// signing and HTTP verification keys, and counters on the graph's velocity
// policy.
func selectReferenceSecurityKeyStepUp(t *testing.T, c *reference.StoreConfiguration, host *url.URL, origin string, actions []proofauth.Purpose, audience string) {
	t.Helper()
	requestKeys, err := kernel.NewRequestKeyConfig("reference-security-key-step-up", [32]byte{201}, c.OTP.RequestKeys.Policy)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{202}, 32))
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{203}, ed25519.SeedSize))
	defer clear(key)
	signing, err := mfapg.NewFactorVerificationSigningKey("reference-security-key-step-up", key)
	if err != nil {
		t.Fatal(err)
	}
	public := map[string]ed25519.PublicKey{"reference-security-key-step-up": key.Public().(ed25519.PublicKey)}
	counters := c.PasswordSignup.Counters
	commands := *counters.CommandCounters
	commands.Policy, commands.Keys = c.Velocity.Native.Policy, c.Velocity.Native.Keys
	admitted, err := commands.Policy.Admit("identity.mfa.security-key-step-up-options")
	if err != nil {
		t.Fatal(err)
	}
	counters.PolicyVersion, counters.CommandCounters, counters.EnforceLockouts = admitted.PolicyVersion, &commands, true
	c.SecurityKeys.StepUp = &reference.SecurityKeyStepUpConfiguration{CSRFKeys: c.PasswordVerification.CSRFKeys, Native: mfapg.SecurityKeyActiveStepUpConfig{
		ConfigurationID: "reference-security-key-step-up-v1", PolicyID: "reference-security-key-step-up", PolicyVersion: 1,
		MaximumDuration: 3 * time.Second, Coordinator: c.PasswordSignin.Native.Coordinator, RequestKeys: requestKeys,
		Protocol:            webauthn.Config{TenantID: otpTenant, RelyingParty: webauthn.RelyingParty{ID: host.Hostname(), Name: "Example", Origins: []string{origin}, Version: 1}, ChallengeKey: challenge, MaximumDuration: 3 * time.Second},
		OrganizationActions: slices.Clone(actions), SigningKey: signing, VerificationKeys: public,
		Issuer: origin, Environment: "reference", Audience: audience, TTL: 2 * time.Minute,
		Risk:     risk.ProtectedProviderAdmissionCustodyConfig{ConfigurationID: "reference-security-key-step-up-v1", Keys: c.OTP.RiskKeys},
		Counters: counters,
	}}
	c.HTTPMFASecurityKeyStepUp = &reference.HTTPMFASecurityKeyStepUpConfiguration{Purposes: slices.Clone(actions), TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)}, VerificationNamespace: "reference-security-key-step-up-http", VerificationKey: [32]byte{204}}
}
