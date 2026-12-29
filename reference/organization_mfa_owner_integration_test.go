//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"io"
	"net/http"
	"reflect"
	"slices"
	"testing"
	"time"

	proofauth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/mfa"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

func TestReferencePostgresOrganizationMFAOwnerHTTPS(t *testing.T) {
	// A TOTP-enrolled owner archives, restores and transfers an organization
	// over HTTPS, each with a one-use TOTP step-up bound to that action.
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, mfaEnrollment: true, passwordMFA: true, organizationMFA: true,
		activeStepUp: true, regeneration: true, passwordRecovery: true, organizationMFAOwner: true,
	}, true)
}

// configureReferenceOrganizationMFAOwner selects the TOTP owner profiles: the
// step-up issues the owner actions' proofs, and the action audiences are the
// step-up's own, which its proofs carry.
func configureReferenceOrganizationMFAOwner(c *reference.StoreConfiguration) {
	audience := c.MFAEnrollment.ActiveStepUp.Audience
	actions := []proofauth.Purpose{proofauth.Purpose(organization.Archive), proofauth.Purpose(organization.Restore), proofauth.Purpose(organization.OwnerTransfer)}
	c.MFAEnrollment.ActiveStepUp.OrganizationActions = actions
	primary := func(op organization.Operation) passwordpg.ActionPrimaryConfig {
		return passwordpg.ActionPrimaryConfig{Action: string(op), Audience: audience, MaximumAge: 2 * time.Minute, Transport: session.CredentialBearer}
	}
	c.Organization.Lifecycle = &reference.OrganizationLifecycleConfiguration{Archive: primary(organization.Archive), Restore: primary(organization.Restore)}
	c.Organization.OwnerTransfer = &reference.OrganizationOwnerTransferConfiguration{Primary: primary(organization.OwnerTransfer)}
	c.HTTPOrganization.Archive, c.HTTPOrganization.Restore, c.HTTPOrganization.OwnerTransfer = true, true, true
	// Single-factor owners keep password proofs for the same actions and
	// audience.
	targets := slices.DeleteFunc(slices.Clone(c.PasswordVerification.Native.Targets), func(target passwordpg.ReauthenticationTarget) bool {
		return slices.Contains(actions, proofauth.Purpose(target.Action))
	})
	for _, action := range actions {
		targets = append(targets, passwordpg.ReauthenticationTarget{Purpose: "identity.password.verify", Action: string(action), Audience: audience})
	}
	c.PasswordVerification.Native.Targets = targets
	if d := c.Organization.Deletion; d != nil {
		// Deletion joins the owner actions: a TOTP-enrolled owner deletes
		// with a delete-bound step-up under the same audience.
		deletion := *d
		deletion.Primary.Audience, deletion.Profile.ProofAudience = audience, audience
		c.Organization.Deletion = &deletion
		c.MFAEnrollment.ActiveStepUp.OrganizationActions = append(c.MFAEnrollment.ActiveStepUp.OrganizationActions, proofauth.Purpose(organization.Delete))
		c.PasswordVerification.Native.Targets = append(slices.DeleteFunc(c.PasswordVerification.Native.Targets, func(target passwordpg.ReauthenticationTarget) bool {
			return target.Action == string(organization.Delete)
		}), passwordpg.ReauthenticationTarget{Purpose: "identity.password.verify", Action: string(organization.Delete), Audience: audience})
	}
}

// TestReferencePostgresOrganizationMFADeletionHTTPS proves organization
// deletion in a password/TOTP graph: a TOTP-enrolled owner retains the plan
// and admits the deletion with delete-bound step-ups, a password proof is
// refused for that owner, and the deletion closes.
func TestReferencePostgresOrganizationMFADeletionHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, mfaEnrollment: true, passwordMFA: true, organizationMFA: true,
		activeStepUp: true, regeneration: true, passwordRecovery: true, organizationMFAOwner: true, organizationDeletion: true,
	}, true)
}

func proveReferenceOrganizationMFAOwnerHTTPS(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, deps reference.ReferenceDependencies, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	// The TOTP owner profiles need the step-up to issue each action's proof
	// under the actions' own audience.
	for name, alter := range map[string]func(*reference.StoreConfiguration){
		"step-up omits an action": func(s *reference.StoreConfiguration) {
			stepUp := *s.MFAEnrollment.ActiveStepUp
			stepUp.OrganizationActions = []proofauth.Purpose{proofauth.Purpose(organization.Archive), proofauth.Purpose(organization.Restore)}
			enrollment := *s.MFAEnrollment
			enrollment.ActiveStepUp, s.MFAEnrollment = &stepUp, &enrollment
		},
		"step-up selects delete": func(s *reference.StoreConfiguration) {
			stepUp := *s.MFAEnrollment.ActiveStepUp
			stepUp.OrganizationActions = append(slices.Clone(stepUp.OrganizationActions), proofauth.Purpose("identity.organization.delete"))
			enrollment := *s.MFAEnrollment
			enrollment.ActiveStepUp, s.MFAEnrollment = &stepUp, &enrollment
		},
		"step-up audience differs": func(s *reference.StoreConfiguration) {
			stepUp := *s.MFAEnrollment.ActiveStepUp
			stepUp.Audience = "foreign-step-up-audience"
			enrollment := *s.MFAEnrollment
			enrollment.ActiveStepUp, s.MFAEnrollment = &stepUp, &enrollment
		},
	} {
		if name == "step-up selects delete" && c.Organization.Deletion != nil {
			// Beside deletion the step-up issues delete proofs.
			continue
		}
		candidate := c
		alter(&candidate)
		graph, err := reference.ComposeStores(candidate, deps)
		if err == nil {
			bounded, cancel := context.WithTimeout(context.Background(), time.Second)
			_ = graph.Close(bounded)
			cancel()
			t.Fatal("an unusable TOTP owner profile was selected", name)
		}
		want := "reference_organization_totp_primary"
		if name == "step-up selects delete" {
			want = "reference_mfa_organization_delete"
		}
		if invalid, ok := errors.AsType[identity.InvalidInputError](err); !ok || invalid.Field != want {
			t.Fatal("an unusable TOTP owner profile was refused for another reason", name, err)
		}
	}
	if c.Organization.Deletion != nil {
		// The deletion graph proves deletion alone: TOTP verification is a
		// credential mutation the fixture's velocity policy allows five times
		// per network in fifteen minutes, which the owner journey spends.
		proveReferenceOrganizationMFADeletion(t, ctx, f, features, workers, client, base, origin, messages, c)
		return
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	var signedIn organizationTestHuman
	var factor mfa.FactorID
	var archiveProof proofauth.ReauthenticationProof
	// The owner's registration session predates its TOTP enrollment and stays
	// a valid single-factor session.
	var singleFactor organizationTestHuman
	ownerCookies, ownerCSRF := referenceAdminThroughMFAObserved(t, ctx, &transport, base, origin, features, workers, messages, "org-mfa-lifecycle-owner", "synthetic-registration-password", nil, nil, true, false, nil,
		func(human organizationTestHuman, id mfa.FactorID, code string) {
			signedIn, factor = human, id
			_, archiveProof = prepareReferenceNativeTOTPProofOriginForPurpose(t, ctx, f, features, human, id, code, origin, proofauth.Purpose(organization.Archive))
		}, func(registered organizationTestHuman) { singleFactor = registered })
	owner := organizationHumanFromSession(t, ctx, sessions, ownerCookies, ownerCSRF)
	member := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "org-mfa-lifecycle-member")
	// Each later step-up takes the next TOTP step: wait until the previously
	// used step is current, then the configured skew admits the following one.
	next := signedIn.totpNextAt
	stepUp := func(purpose organization.Operation) proofauth.ReauthenticationProof {
		t.Helper()
		select {
		case <-time.After(time.Until(next)):
		case <-ctx.Done():
			t.Fatal("deadline waiting for the next TOTP step")
		}
		next = next.Add(30 * time.Second)
		_, proof := prepareReferenceNativeTOTPProofOriginForPurpose(t, ctx, f, features, signedIn, factor, passwordMFAFixtureCode(signedIn.totpSecret, next), origin, proofauth.Purpose(purpose))
		return proof
	}
	mutateAs := func(h organizationTestHuman, path string, body map[string]any, key string) (int, organizationhttp.MutationResponse) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(wire)
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+h.auth.Bearer.Token())
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", key)
		response, err := transport.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		out, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(out) > 16384 || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || bytes.Contains(out, []byte(h.auth.Bearer.Token())) {
			t.Fatal("organization mutation response custody")
		}
		var projection organizationhttp.MutationResponse
		if json.Unmarshal(out, &projection) != nil {
			t.Fatal("organization mutation schema", response.StatusCode, string(out))
		}
		return response.StatusCode, projection
	}
	mutate := func(path string, body map[string]any, key string) (int, organizationhttp.MutationResponse) {
		return mutateAs(owner, path, body, key)
	}
	// passwordProof asks the real password verification for h's session; it
	// binds the browser device, which a pre-auth issue sets as a cookie.
	passwordProofDevice := func(h organizationTestHuman, action organization.Operation, device bool) (int, string) {
		t.Helper()
		issue, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/session/preauth-issue", bytes.NewReader([]byte(`{"method":"password"}`)))
		if err != nil {
			t.Fatal(err)
		}
		issue.Header.Set("Content-Type", "application/json")
		issue.Header.Set("Origin", origin)
		issued, err := transport.Do(issue)
		if err != nil {
			t.Fatal(err)
		}
		_ = issued.Body.Close()
		wire, err := json.Marshal(map[string]string{"password": "synthetic-registration-password", "purpose": "identity.password.verify", "action": string(action), "audience": c.Organization.OwnerTransfer.Primary.Audience})
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/password/verify", bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", h.csrf)
		cookies := slices.Clone(h.cookies)
		if device {
			cookies = append(cookies, issued.Cookies()...)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := transport.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		out, _ := io.ReadAll(io.LimitReader(response.Body, 16385))
		_ = response.Body.Close()
		var verified passwordhttp.VerificationResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(out, &verified) != nil || !verified.Verified || verified.Proof == nil {
			return response.StatusCode, ""
		}
		return response.StatusCode, verified.Proof.ProofID
	}
	passwordProof := func(h organizationTestHuman, action organization.Operation) (int, string) {
		return passwordProofDevice(h, action, true)
	}
	code, created := mutate("/v1/organization/create", map[string]any{"name": "MFA Owner Organization", "slug": "mfa-owner-organization"}, "org-mfa-owner-create")
	if code != http.StatusOK || !created.Committed {
		t.Fatal("a password/TOTP owner could not create an organization", code, created.Error)
	}
	org := created.OrganizationID
	code, added := mutate("/v1/organization/member/add", map[string]any{"organizationID": org, "userID": member.user, "role": string(organization.RoleMember), "organizationVersion": created.AfterVersion, "memberVersion": 0}, "org-mfa-owner-add")
	if code != http.StatusOK || !added.Committed {
		t.Fatal("a password/TOTP owner could not add a member", code, added.Error)
	}
	lifecycle := func(op organization.Operation, version uint64, proof proofauth.ReauthenticationProof, key string) (int, organizationhttp.MutationResponse) {
		return mutate("/v1/organization/"+map[organization.Operation]string{organization.Archive: "archive", organization.Restore: "restore"}[op], map[string]any{"organizationID": org, "organizationVersion": version, "reason": "operator-request", "proofID": string(proof.Proof.ID)}, key)
	}
	code, archived := lifecycle(organization.Archive, added.AfterVersion, archiveProof, "org-mfa-owner-archive")
	if code != http.StatusOK || !archived.Committed || archived.AfterVersion != added.AfterVersion+1 {
		t.Fatal("a TOTP-enrolled owner could not archive with an action-bound step-up", code, archived.Error)
	}
	if code, again := lifecycle(organization.Archive, added.AfterVersion, archiveProof, "org-mfa-owner-archive"); code != http.StatusOK || !reflect.DeepEqual(again, archived) {
		t.Fatal("the archive's same-key replay changed", code, again.Error)
	}
	var used int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_mfa.factor_verifications WHERE proof_id=$1 AND used_purpose='identity.organization.archive'`, string(archiveProof.Proof.ID)).Scan(&used); err != nil || used != 1 {
		t.Fatal("the archive did not consume its step-up proof once", used, err)
	}
	restoreProof := stepUp(organization.Restore)
	// The archive's spent proof, and a restore proof for archive, are refused.
	if code, out := lifecycle(organization.Restore, archived.AfterVersion, archiveProof, "org-mfa-owner-restore-spent"); code == http.StatusOK || out.Committed {
		t.Fatal("a spent archive proof restored the organization", code)
	}
	if code, out := lifecycle(organization.Archive, archived.AfterVersion, restoreProof, "org-mfa-owner-restore-swapped"); code == http.StatusOK || out.Committed {
		t.Fatal("a restore proof archived the organization", code)
	}
	// A password/TOTP session may not present a password proof, and the
	// enrolled owner's older single-factor session may not act at all.
	for name, h := range map[string]organizationTestHuman{"password/TOTP session": owner, "enrolled owner's single-factor session": singleFactor} {
		status, proof := passwordProof(h, organization.Restore)
		if proof == "" {
			if status == http.StatusOK {
				t.Fatal("password verification answered without a proof", name)
			}
			continue
		}
		code, out := mutateAs(h, "/v1/organization/restore", map[string]any{"organizationID": org, "organizationVersion": archived.AfterVersion, "reason": "operator-request", "proofID": proof}, "org-mfa-owner-restore-password-"+map[bool]string{true: "mfa", false: "sfa"}[h.sessionID == owner.sessionID])
		if code == http.StatusOK || out.Committed {
			t.Fatal("a password proof restored a TOTP-enrolled owner's organization", name, code)
		}
	}
	code, restored := lifecycle(organization.Restore, archived.AfterVersion, restoreProof, "org-mfa-owner-restore")
	if code != http.StatusOK || !restored.Committed {
		t.Fatal("a TOTP-enrolled owner could not restore with an action-bound step-up", code, restored.Error)
	}
	transferProof := stepUp(organization.OwnerTransfer)
	var ownerVersion, memberVersion uint64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT version FROM organization.memberships WHERE organization_id=$1 AND user_id=$2),(SELECT version FROM organization.memberships WHERE organization_id=$1 AND user_id=$3)`, string(org), string(owner.user), string(member.user)).Scan(&ownerVersion, &memberVersion); err != nil {
		t.Fatal("read membership versions", err)
	}
	transferBody := map[string]any{"organizationID": org, "targetUserID": member.user, "organizationVersion": restored.AfterVersion, "sourceVersion": ownerVersion, "targetVersion": memberVersion, "proofID": string(transferProof.Proof.ID)}
	// The target's factor generation moving between preparation and Work
	// refuses the transfer, and rolls back so the proof stays unused.
	if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION organization.move_transfer_target_factor() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=NEW.tenant_id AND user_id='`+string(member.user)+`'; RETURN NEW; END $$; CREATE TRIGGER move_transfer_target_factor AFTER UPDATE ON organization.organizations FOR EACH ROW EXECUTE FUNCTION organization.move_transfer_target_factor()`); err != nil {
		t.Fatal(err)
	}
	code, moved := mutate("/v1/organization/owner-transfer", transferBody, "org-mfa-owner-transfer-moved")
	if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER move_transfer_target_factor ON organization.organizations; DROP FUNCTION organization.move_transfer_target_factor()`); err != nil {
		t.Fatal(err)
	}
	if code == http.StatusOK || moved.Committed {
		t.Fatal("a transfer committed after the target's factor generation moved", code)
	}
	code, transferred := mutate("/v1/organization/owner-transfer", transferBody, "org-mfa-owner-transfer")
	if code != http.StatusOK || !transferred.Committed {
		t.Fatal("a TOTP-enrolled owner could not transfer ownership with an action-bound step-up", code, transferred.Error)
	}
	if code, again := mutate("/v1/organization/owner-transfer", transferBody, "org-mfa-owner-transfer"); code != http.StatusOK || !reflect.DeepEqual(again, transferred) {
		t.Fatal("the transfer's same-key replay changed", code, again.Error)
	}
	var ownerRole, memberRole string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT role FROM organization.memberships WHERE organization_id=$1 AND user_id=$2),(SELECT role FROM organization.memberships WHERE organization_id=$1 AND user_id=$3)`, string(org), string(owner.user), string(member.user)).Scan(&ownerRole, &memberRole); err != nil || ownerRole != "member" || memberRole != "owner" {
		t.Fatal("ownership did not move", ownerRole, memberRole, err)
	}
	// A single-factor owner transfers to a TOTP-enrolled member with an
	// ordinary password proof; the target's enrollment does not block it.
	plain := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "org-mfa-plain-owner")
	code, own := mutateAs(plain, "/v1/organization/create", map[string]any{"name": "Plain Owner Organization", "slug": "plain-owner-organization"}, "org-mfa-plain-create")
	if code != http.StatusOK || !own.Committed {
		t.Fatal("a single-factor owner could not create an organization", code, own.Error)
	}
	code, joined := mutateAs(plain, "/v1/organization/member/add", map[string]any{"organizationID": own.OrganizationID, "userID": owner.user, "role": string(organization.RoleMember), "organizationVersion": own.AfterVersion, "memberVersion": 0}, "org-mfa-plain-add")
	if code != http.StatusOK || !joined.Committed {
		t.Fatal("a single-factor owner could not add the enrolled member", code, joined.Error)
	}
	// Without the browser device a password proof is never issued, so no
	// transfer can present one.
	if status, proof := passwordProofDevice(plain, organization.OwnerTransfer, false); status == http.StatusOK || proof != "" {
		t.Fatal("a password proof was issued without the browser device", status)
	}
	status, plainProof := passwordProof(plain, organization.OwnerTransfer)
	if plainProof == "" {
		t.Fatal("a single-factor owner's password proof", status)
	}
	var plainVersion, enrolledVersion uint64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT version FROM organization.memberships WHERE organization_id=$1 AND user_id=$2),(SELECT version FROM organization.memberships WHERE organization_id=$1 AND user_id=$3)`, string(own.OrganizationID), string(plain.user), string(owner.user)).Scan(&plainVersion, &enrolledVersion); err != nil {
		t.Fatal("read membership versions", err)
	}
	handBody := map[string]any{"organizationID": own.OrganizationID, "targetUserID": owner.user, "organizationVersion": joined.AfterVersion, "sourceVersion": plainVersion, "targetVersion": enrolledVersion, "proofID": plainProof}
	// The target is genuinely enrolled when the transfer runs.
	var active int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT active_factors FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(owner.user)).Scan(&active); err != nil || active < 1 {
		t.Fatal("the transfer target is not TOTP-enrolled", active, err)
	}
	code, handed := mutateAs(plain, "/v1/organization/owner-transfer", handBody, "org-mfa-plain-transfer")
	if code != http.StatusOK || !handed.Committed {
		t.Fatal("a single-factor owner could not transfer to a TOTP-enrolled member", code, handed.Error)
	}
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT role FROM organization.memberships WHERE organization_id=$1 AND user_id=$2),(SELECT role FROM organization.memberships WHERE organization_id=$1 AND user_id=$3)`, string(own.OrganizationID), string(plain.user), string(owner.user)).Scan(&ownerRole, &memberRole); err != nil || ownerRole != "member" || memberRole != "owner" {
		t.Fatal("ownership did not move to the enrolled member", ownerRole, memberRole, err)
	}
}

// proveReferenceOrganizationMFADeletion deletes an organization of a
// TOTP-enrolled owner through proveReferenceOrganizationFactorDeletion.
func proveReferenceOrganizationMFADeletion(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string, c reference.StoreConfiguration) {
	t.Helper()
	// A TOTP-enrolled owner within the velocity budget: enrollment, sign-in
	// and three step-ups.
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	var signedIn organizationTestHuman
	var factor mfa.FactorID
	ownerCookies, ownerCSRF := referenceAdminThroughMFAObserved(t, ctx, client, base, origin, features, workers, messages, "org-mfa-deletion-owner", "synthetic-registration-password", nil, nil, true, false, nil,
		func(human organizationTestHuman, id mfa.FactorID, _ string) { signedIn, factor = human, id })
	owner := organizationHumanFromSession(t, ctx, sessions, ownerCookies, ownerCSRF)
	next := signedIn.totpNextAt
	stepUp := func(purpose organization.Operation) string {
		t.Helper()
		select {
		case <-time.After(time.Until(next)):
		case <-ctx.Done():
			t.Fatal("deadline waiting for the next TOTP step")
		}
		next = next.Add(30 * time.Second)
		_, proof := prepareReferenceNativeTOTPProofOriginForPurpose(t, ctx, f, features, signedIn, factor, passwordMFAFixtureCode(signedIn.totpSecret, next), origin, proofauth.Purpose(purpose))
		return string(proof.Proof.ID)
	}
	proveReferenceOrganizationFactorDeletion(t, ctx, f, features, workers, client, base, origin, messages, c, owner, func(op organization.Operation, _ organization.ID) string { return stepUp(op) }, "TOTP", true)
}

// proveReferenceOrganizationFactorDeletion deletes an organization of an
// MFA-enrolled owner whose kind step-up (TOTP or OTP) stepUp returns: the
// plan and the admission each spend a delete-bound step-up, a password proof
// is refused for that owner, and the reconciler closes the deletion. With
// plain, a non-enrolled owner in the same graph then deletes with password
// proofs.
func proveReferenceOrganizationFactorDeletion(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string, c reference.StoreConfiguration, owner organizationTestHuman, stepUp func(organization.Operation, organization.ID) string, kind string, plain bool) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	client = &transport
	mutate := func(path string, body map[string]any, key string) (int, organizationhttp.MutationResponse) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+owner.auth.Bearer.Token())
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", key)
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		out, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		if readErr != nil || response.Body.Close() != nil || len(out) > 16384 {
			t.Fatal("organization mutation response custody")
		}
		var projection organizationhttp.MutationResponse
		if json.Unmarshal(out, &projection) != nil {
			t.Fatal("organization mutation schema", response.StatusCode, string(out))
		}
		return response.StatusCode, projection
	}
	postAs := func(h organizationTestHuman, path string, body map[string]any, requestKey string) (int, []byte) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+h.auth.Bearer.Token())
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", requestKey)
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		out, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		if readErr != nil || response.Body.Close() != nil || len(out) > 16384 {
			t.Fatal("deletion HTTP cleanup")
		}
		return response.StatusCode, out
	}
	post := func(path string, body map[string]any, requestKey string) (int, []byte) {
		t.Helper()
		return postAs(owner, path, body, requestKey)
	}
	// passwordProof asks the real password verification for the owner's
	// session, with the browser device a pre-auth issue sets.
	passwordProof := func(h organizationTestHuman, action organization.Operation) (int, string) {
		t.Helper()
		issue, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/session/preauth-issue", bytes.NewReader([]byte(`{"method":"password"}`)))
		if err != nil {
			t.Fatal(err)
		}
		issue.Header.Set("Content-Type", "application/json")
		issue.Header.Set("Origin", origin)
		issued, err := client.Do(issue)
		if err != nil {
			t.Fatal(err)
		}
		_ = issued.Body.Close()
		wire, err := json.Marshal(map[string]string{"password": "synthetic-registration-password", "purpose": "identity.password.verify", "action": string(action), "audience": c.Organization.Deletion.Primary.Audience})
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/password/verify", bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", h.csrf)
		for _, cookie := range append(slices.Clone(h.cookies), issued.Cookies()...) {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		out, _ := io.ReadAll(io.LimitReader(response.Body, 16385))
		_ = response.Body.Close()
		var verified passwordhttp.VerificationResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(out, &verified) != nil || !verified.Verified || verified.Proof == nil {
			return response.StatusCode, ""
		}
		return response.StatusCode, verified.Proof.ProofID
	}
	referenceDeletionNextUser.Lock()
	referenceDeletionNextUser.armed = true
	referenceDeletionNextUser.Unlock()
	admin := registerReferenceOrganizationHuman(t, ctx, client, base, origin, features, workers, messages, "privacy-admin")
	if admin.user != referenceDeletionPrivacyAdmin {
		t.Fatal("the privacy administrator was not allocated", admin.user)
	}
	code, created := mutate("/v1/organization/create", map[string]any{"name": "MFA Deletion Organization", "slug": "reference-deletion"}, "org-mfa-deletion-create")
	if code != http.StatusOK || !created.Committed {
		t.Fatal("an MFA-enrolled owner could not create the organization", kind, code, created.Error)
	}
	org := organization.ID(created.OrganizationID)
	// When the delivery consumer is composed, the owner invites the privacy
	// administrator and resends it before deletion, so the closure retires
	// both queued deliveries.
	var invitations []identity.CommandID
	composed, err := features.OrganizationDeletionComposedConsumers()
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(composed, "identity/delivery") {
		code, wire := post("/v1/organization/invitation-send", map[string]any{"organizationID": org, "organizationVersion": created.AfterVersion, "recipientUserID": admin.user, "recipientIdentifierID": admin.identifier}, "org-mfa-deletion-invitation-send")
		var sent organizationhttp.InvitationSendResponse
		if code != http.StatusOK || json.Unmarshal(wire, &sent) != nil || !sent.Committed || sent.InvitationID == "" || sent.DeliveryState != "queued" {
			t.Fatal("invitation before deletion", code, string(wire))
		}
		code, wire = post("/v1/organization/invitation/resend", map[string]any{"organizationID": org, "organizationVersion": created.AfterVersion, "invitationID": sent.InvitationID, "invitationVersion": uint64(1)}, "org-mfa-deletion-invitation-resend")
		var resent organizationhttp.InvitationResendResponse
		if code != http.StatusOK || json.Unmarshal(wire, &resent) != nil || !resent.Committed || resent.DeliveryState != "queued" {
			t.Fatal("invitation resend before deletion", code, string(wire))
		}
		invitations = append(invitations, sent.CommandID, resent.CommandID)
	}
	// The journey's lifecycle helper targets its own organization; this one
	// archives through mutate with the delete organization's ID.
	code, archived := mutate("/v1/organization/archive", map[string]any{"organizationID": org, "organizationVersion": created.AfterVersion, "reason": "operator-request", "proofID": stepUp(organization.Archive, org)}, "org-mfa-deletion-archive")
	if code != http.StatusOK || !archived.Committed {
		t.Fatal("archive before deletion", code, archived.Error)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE organization.organizations SET lifecycle_changed_at=clock_timestamp()-interval '31 days' WHERE tenant_id=$1 AND organization_id=$2`, otpTenant, string(org)); err != nil {
		t.Fatal("move the archive past the restoration window", err)
	}
	holds, err := features.OrganizationLegalHolds()
	if err != nil {
		t.Fatal(err)
	}
	current, err := holds.Get(ctx, organization.OrganizationHoldReadRequest{Authentication: admin.auth, OrganizationID: org, CorrelationID: "mfa-deletion-hold-read"})
	if err != nil {
		t.Fatal("legal hold read", err)
	}
	key, err := identity.NewIdempotencyKey([]byte("mfa-deletion-hold-initialize"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := holds.Change(ctx, organizationpg.OrganizationHoldOperationRequest{Authentication: admin.auth, IdempotencyKey: key, Expected: current.Record, Change: organization.OrganizationHoldInitializeUnheld, Reason: "legal-retention", CorrelationID: "mfa-deletion-hold"}, "127.0.0.1"); err != nil {
		t.Fatal("initialize the legal hold", err)
	}
	var version uint64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT version FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, otpTenant, string(org)).Scan(&version); err != nil {
		t.Fatal(err)
	}
	// A password/MFA owner never holds a password proof for delete: native
	// password verification denies factor sessions by design (see
	// sessionpg.OriginalSessionAdmission), so it refuses issuance with 403.
	// The plan's refusal of a password proof from such a session is proven
	// by go-organization's deletion preparation tests.
	if status, proof := passwordProof(owner, organization.Delete); status != http.StatusForbidden || proof != "" {
		t.Fatal("password verification did not deny the MFA-enrolled owner's session", kind, status, proof != "")
	}
	code, wire := post("/v1/organization/deletion-plan", map[string]any{"organizationID": org, "organizationVersion": version, "proofID": stepUp(organization.Delete, org)}, "org-mfa-deletion-plan")
	var plan organizationhttp.DeletionPlanResponse
	if code != http.StatusOK || json.Unmarshal(wire, &plan) != nil || plan.OrganizationID != org {
		t.Fatal("an MFA-enrolled owner could not retain the deletion plan with a delete step-up", kind, code, string(wire))
	}
	code, wire = post("/v1/organization/delete", map[string]any{"organizationID": org, "organizationVersion": plan.OrganizationVersion, "planDigest": plan.PlanDigest, "reason": "operator-request", "proofID": stepUp(organization.Delete, org)}, "org-mfa-deletion-delete")
	var admitted organizationhttp.MutationResponse
	if code != http.StatusOK || json.Unmarshal(wire, &admitted) != nil || !admitted.Committed || admitted.Cascade == nil || admitted.Cascade.Status != "deletion-pending" {
		t.Fatal("an MFA-enrolled owner could not admit the deletion with a delete step-up", kind, code, string(wire))
	}
	proveReferenceOrganizationDeletionClosure(t, ctx, f, features, org, plan, invitations, admin)
	if !plain {
		return
	}
	proveReferenceOrganizationMFAGraphPasswordDeletion(t, ctx, f, client, base, origin, features, workers, messages, admin, passwordProof, postAs)
}

// proveReferenceOrganizationMFAGraphPasswordDeletion admits, in the same
// password/TOTP graph, the deletion of an organization whose owner has no
// TOTP enrolled: the plan and the admission take ordinary password proofs.
func proveReferenceOrganizationMFAGraphPasswordDeletion(t *testing.T, ctx context.Context, f liveStores, client *http.Client, base, origin string, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, admin organizationTestHuman, passwordProof func(organizationTestHuman, organization.Operation) (int, string), postAs func(organizationTestHuman, string, map[string]any, string) (int, []byte)) {
	t.Helper()
	plain := registerReferenceOrganizationHuman(t, ctx, client, base, origin, features, workers, messages, "org-mfa-deletion-plain-owner")
	mutation := func(path string, body map[string]any, key string) organizationhttp.MutationResponse {
		t.Helper()
		code, wire := postAs(plain, path, body, key)
		var out organizationhttp.MutationResponse
		if code != http.StatusOK || json.Unmarshal(wire, &out) != nil || !out.Committed {
			t.Fatal("a non-enrolled owner's organization mutation", path, code, string(wire))
		}
		return out
	}
	proof := func(action organization.Operation) string {
		t.Helper()
		status, id := passwordProof(plain, action)
		if id == "" {
			t.Fatal("no password proof for a non-enrolled owner", action, status)
		}
		return id
	}
	created := mutation("/v1/organization/create", map[string]any{"name": "Plain Deletion Organization", "slug": "plain-deletion-organization"}, "org-mfa-plain-deletion-create")
	org := organization.ID(created.OrganizationID)
	mutation("/v1/organization/archive", map[string]any{"organizationID": org, "organizationVersion": created.AfterVersion, "reason": "operator-request", "proofID": proof(organization.Archive)}, "org-mfa-plain-deletion-archive")
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE organization.organizations SET lifecycle_changed_at=clock_timestamp()-interval '31 days' WHERE tenant_id=$1 AND organization_id=$2`, otpTenant, string(org)); err != nil {
		t.Fatal("move the archive past the restoration window", err)
	}
	holds, err := features.OrganizationLegalHolds()
	if err != nil {
		t.Fatal(err)
	}
	current, err := holds.Get(ctx, organization.OrganizationHoldReadRequest{Authentication: admin.auth, OrganizationID: org, CorrelationID: "mfa-plain-deletion-hold-read"})
	if err != nil {
		t.Fatal("legal hold read", err)
	}
	key, err := identity.NewIdempotencyKey([]byte("mfa-plain-deletion-hold-initialize"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := holds.Change(ctx, organizationpg.OrganizationHoldOperationRequest{Authentication: admin.auth, IdempotencyKey: key, Expected: current.Record, Change: organization.OrganizationHoldInitializeUnheld, Reason: "legal-retention", CorrelationID: "mfa-plain-deletion-hold"}, "127.0.0.1"); err != nil {
		t.Fatal("initialize the legal hold", err)
	}
	var version uint64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT version FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, otpTenant, string(org)).Scan(&version); err != nil {
		t.Fatal(err)
	}
	code, wire := postAs(plain, "/v1/organization/deletion-plan", map[string]any{"organizationID": org, "organizationVersion": version, "proofID": proof(organization.Delete)}, "org-mfa-plain-deletion-plan")
	var plan organizationhttp.DeletionPlanResponse
	if code != http.StatusOK || json.Unmarshal(wire, &plan) != nil || plan.OrganizationID != org {
		t.Fatal("a non-enrolled owner in a password/TOTP graph could not retain the deletion plan with a password proof", code, string(wire))
	}
	admitted := mutation("/v1/organization/delete", map[string]any{"organizationID": org, "organizationVersion": plan.OrganizationVersion, "planDigest": plan.PlanDigest, "reason": "operator-request", "proofID": proof(organization.Delete)}, "org-mfa-plain-deletion-delete")
	if admitted.Cascade == nil || admitted.Cascade.Status != "deletion-pending" {
		t.Fatal("a non-enrolled owner's password-proof deletion was not admitted as pending", admitted.Cascade)
	}
}
