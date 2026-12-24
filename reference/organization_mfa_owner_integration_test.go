//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
