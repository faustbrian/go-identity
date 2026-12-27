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

	auth "github.com/faustbrian/go-authentication/v2"
	proofauth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/mfa"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

func TestReferencePostgresOrganizationMFAOTPOwnerHTTPS(t *testing.T) {
	// An OTP-enrolled owner archives, restores and transfers an organization
	// over HTTPS, each with a one-use OTP step-up proof bound to that action;
	// the command uses the OTP profile because its proof is an OTP proof.
	called := false
	// The graph is OTP-only: the OTP selector replaces TOTP enrollment, so
	// the owner actions have OTP profiles and no TOTP ones.
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, mfaOTPEnrollment: true, mfaOTPActive: true,
		organizationMFAOTPOwner: true, organizationOTPOwnerCalled: &called,
	}, true)
	if !called {
		t.Fatal("the OTP owner journey never received an OTP-completed session")
	}
}

// configureReferenceOrganizationMFAOTPOwner selects the OTP owner profiles:
// the OTP step-up issues the owner actions' proofs, and the action audiences
// are the step-up's own, which its proofs carry. Single-factor owners keep
// password proofs for the same actions and audience.
func configureReferenceOrganizationMFAOTPOwner(c *reference.StoreConfiguration) {
	actions := []proofauth.Purpose{proofauth.Purpose(organization.Archive), proofauth.Purpose(organization.Restore), proofauth.Purpose(organization.OwnerTransfer)}
	stepUp := *c.MFAOTPEnrollment.ActiveStepUp
	stepUp.Native.OrganizationActions = actions
	enrollment := *c.MFAOTPEnrollment
	enrollment.ActiveStepUp, c.MFAOTPEnrollment = &stepUp, &enrollment
	audience := stepUp.Native.Audience
	primary := func(op organization.Operation) passwordpg.ActionPrimaryConfig {
		return passwordpg.ActionPrimaryConfig{Action: string(op), Audience: audience, MaximumAge: 2 * time.Minute, Transport: session.CredentialBearer}
	}
	c.Organization.Lifecycle = &reference.OrganizationLifecycleConfiguration{Archive: primary(organization.Archive), Restore: primary(organization.Restore)}
	c.Organization.OwnerTransfer = &reference.OrganizationOwnerTransferConfiguration{Primary: primary(organization.OwnerTransfer)}
	c.HTTPOrganization.Archive, c.HTTPOrganization.Restore, c.HTTPOrganization.OwnerTransfer = true, true, true
	targets := slices.DeleteFunc(slices.Clone(c.PasswordVerification.Native.Targets), func(target passwordpg.ReauthenticationTarget) bool {
		return slices.Contains(actions, proofauth.Purpose(target.Action))
	})
	for _, action := range actions {
		targets = append(targets, passwordpg.ReauthenticationTarget{Purpose: "identity.password.verify", Action: string(action), Audience: audience})
	}
	c.PasswordVerification.Native.Targets = targets
}

func proveReferenceOrganizationMFAOTPOwnerHTTPS(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, cookies []*http.Cookie, csrfWire string, factor mfa.FactorID, user identity.UserID, messages <-chan string) {
	t.Helper()
	if f.organizationOTPOwnerCalled != nil {
		*f.organizationOTPOwnerCalled = true
	}
	// Deletion stays TOTP-only: an OTP step-up that would issue delete proofs
	// is refused at composition, so no OTP delete proof can exist.
	if f.organizationOTPOwnerDeps != nil {
		candidate := f.config
		stepUp := *candidate.MFAOTPEnrollment.ActiveStepUp
		stepUp.Native.OrganizationActions = append(slices.Clone(stepUp.Native.OrganizationActions), proofauth.Purpose(organization.Delete))
		enrollment := *candidate.MFAOTPEnrollment
		enrollment.ActiveStepUp, candidate.MFAOTPEnrollment = &stepUp, &enrollment
		graph, err := reference.ComposeStores(candidate, *f.organizationOTPOwnerDeps)
		if err == nil {
			bounded, cancel := context.WithTimeout(context.Background(), time.Second)
			_ = graph.Close(bounded)
			cancel()
			t.Fatal("an OTP step-up that issues organization delete proofs was composed")
		}
		if invalid, ok := errors.AsType[identity.InvalidInputError](err); !ok || invalid.Field != "reference_mfa_otp_organization_delete" {
			t.Fatal("an OTP delete selection was refused for another reason", err, invalid.Field)
		}
	} else {
		t.Fatal("the OTP owner journey has no dependencies to compose the deletion refusal")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	owner := organizationHumanFromSession(t, ctx, sessions, cookies, csrfWire)
	if owner.user != user {
		t.Fatal("the OTP-completed session belongs to another user")
	}
	member := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "org-otp-owner-member")
	stepUp, err := features.MFAOTPActiveStepUp()
	if err != nil {
		t.Fatal("the OTP step-up is not composed", err)
	}
	csrf, err := session.ParseCSRFToken(csrfWire)
	if err != nil {
		t.Fatal(err)
	}
	sends := 0
	var lastSend time.Time
	// otpProof sends a real OTP step-up challenge for purpose, reads the
	// delivered code and verifies it into an action-bound OTP proof. It uses
	// the Go API because no HTTP OTP step-up route exists yet (a recorded W2
	// gap); the organization actions themselves run over HTTPS.
	otpProof := func(purpose organization.Operation) proofauth.ReauthenticationProof {
		t.Helper()
		// The step-up policy spaces sends by its 30-second resend interval
		// and allows three; this journey sends exactly three.
		if sends > 0 {
			select {
			case <-time.After(time.Until(lastSend.Add(31 * time.Second))):
			case <-ctx.Done():
				t.Fatal("deadline waiting for the OTP resend interval")
			}
		}
		sends++
		lastSend = time.Now()
		caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)}, Action: "identity.mfa.otp-send", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}, Environment: authorization.Environment{Time: time.Now().UTC()}}}
		key, _ := identity.NewIdempotencyKey([]byte("reference-org-otp-owner-send-" + string(purpose)))
		custody := mfa.OTPAuthenticatedStepUp{Session: auth.NewBearerCredential(cookies[0].Value), CSRFToken: csrf, Purpose: proofauth.Purpose(purpose)}
		sent, err := stepUp.OtpSend(ctx, mfa.OtpSendRequest{TenantID: otpTenant, FactorID: factor, Channel: delivery.ChannelEmail, Caller: caller, Origin: origin, Network: "127.0.0.1", IdempotencyKey: key, StepUp: &custody})
		if err != nil || sent.Outcome != identity.CommitOutcomeCommitted || sent.CommandID == "" {
			t.Fatal("the OTP step-up did not send an organization action challenge", purpose, err)
		}
		if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
			t.Fatal("OTP step-up delivery", err)
		}
		var raw string
		select {
		case raw = <-messages:
		case <-ctx.Done():
			t.Fatal("OTP step-up code not delivered")
		}
		code, err := proofauth.NewOneTimeCode(raw)
		if err != nil {
			t.Fatal(err)
		}
		command, _ := identity.NewCommandID()
		caller.Request.Action = "identity.mfa.otp-verify"
		custody.SendCommandID = sent.CommandID
		out, err := stepUp.OtpVerify(ctx, mfa.OtpVerifyRequest{TenantID: otpTenant, CommandID: command, FactorID: factor, Code: code, Caller: caller, Origin: origin, Network: "127.0.0.1", StepUp: &custody})
		proof := out.StepUpProof.Bindings()
		if err != nil || out.Outcome != identity.CommitOutcomeCommitted || proof.Proof.Method != "otp" || proof.Proof.Purpose != proofauth.Purpose(purpose) {
			t.Fatal("the OTP step-up did not issue an action-bound OTP proof", purpose, err)
		}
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
		if readErr != nil || closeErr != nil || len(out) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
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
	code, created := mutate("/v1/organization/create", map[string]any{"name": "OTP Owner Organization", "slug": "otp-owner-organization"}, "org-otp-owner-create")
	if code != http.StatusOK || !created.Committed {
		t.Fatal("a password/OTP owner could not create an organization", code, created.Error)
	}
	org := created.OrganizationID
	code, added := mutate("/v1/organization/member/add", map[string]any{"organizationID": org, "userID": member.user, "role": string(organization.RoleMember), "organizationVersion": created.AfterVersion, "memberVersion": 0}, "org-otp-owner-add")
	if code != http.StatusOK || !added.Committed {
		t.Fatal("a password/OTP owner could not add a member", code, added.Error)
	}
	lifecycle := func(op organization.Operation, version uint64, proof proofauth.ReauthenticationProof, key string) (int, organizationhttp.MutationResponse) {
		return mutate("/v1/organization/"+map[organization.Operation]string{organization.Archive: "archive", organization.Restore: "restore"}[op], map[string]any{"organizationID": org, "organizationVersion": version, "reason": "operator-request", "proofID": string(proof.Proof.ID)}, key)
	}
	archiveProof := otpProof(organization.Archive)
	code, archived := lifecycle(organization.Archive, added.AfterVersion, archiveProof, "org-otp-owner-archive")
	if code != http.StatusOK || !archived.Committed || archived.AfterVersion != added.AfterVersion+1 {
		t.Fatal("an OTP-enrolled owner could not archive with an action-bound OTP step-up", code, archived.Error)
	}
	if code, again := lifecycle(organization.Archive, added.AfterVersion, archiveProof, "org-otp-owner-archive"); code != http.StatusOK || !reflect.DeepEqual(again, archived) {
		t.Fatal("the archive's same-key replay changed", code, again.Error)
	}
	var used int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_mfa.otp_factor_verifications WHERE proof_id=$1 AND used_purpose='identity.organization.archive'`, string(archiveProof.Proof.ID)).Scan(&used); err != nil || used != 1 {
		t.Fatal("the archive did not consume its OTP proof once", used, err)
	}
	restoreProof := otpProof(organization.Restore)
	// The archive's spent proof, and a restore proof for archive, are refused.
	if code, out := lifecycle(organization.Restore, archived.AfterVersion, archiveProof, "org-otp-owner-restore-spent"); code == http.StatusOK || out.Committed {
		t.Fatal("a spent OTP archive proof restored the organization", code)
	}
	if code, out := lifecycle(organization.Archive, archived.AfterVersion, restoreProof, "org-otp-owner-restore-swapped"); code == http.StatusOK || out.Committed {
		t.Fatal("an OTP restore proof archived the organization", code)
	}
	// A proof whose factor generation is no longer current is refused: the
	// account factor generation moves after issuance, and the Work rolls
	// back, leaving the proof unused.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	code, stale := lifecycle(organization.Restore, archived.AfterVersion, restoreProof, "org-otp-owner-restore-stale")
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version-1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)); err != nil {
		t.Fatal(err)
	}
	if code == http.StatusOK || stale.Committed {
		t.Fatal("a proof of a stale OTP factor generation restored the organization", code)
	}
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_mfa.otp_factor_verifications WHERE proof_id=$1 AND used_command_id IS NOT NULL`, string(restoreProof.Proof.ID)).Scan(&used); err != nil || used != 0 {
		t.Fatal("a refused restore consumed its OTP proof", used, err)
	}
	code, restored := lifecycle(organization.Restore, archived.AfterVersion, restoreProof, "org-otp-owner-restore")
	if code != http.StatusOK || !restored.Committed {
		t.Fatal("an OTP-enrolled owner could not restore with an action-bound OTP step-up", code, restored.Error)
	}
	transferProof := otpProof(organization.OwnerTransfer)
	var ownerVersion, memberVersion uint64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT version FROM organization.memberships WHERE organization_id=$1 AND user_id=$2),(SELECT version FROM organization.memberships WHERE organization_id=$1 AND user_id=$3)`, string(org), string(owner.user), string(member.user)).Scan(&ownerVersion, &memberVersion); err != nil {
		t.Fatal("read membership versions", err)
	}
	transferBody := map[string]any{"organizationID": org, "targetUserID": member.user, "organizationVersion": restored.AfterVersion, "sourceVersion": ownerVersion, "targetVersion": memberVersion, "proofID": string(transferProof.Proof.ID)}
	code, transferred := mutate("/v1/organization/owner-transfer", transferBody, "org-otp-owner-transfer")
	if code != http.StatusOK || !transferred.Committed {
		t.Fatal("an OTP-enrolled owner could not transfer ownership with an action-bound OTP step-up", code, transferred.Error)
	}
	if code, again := mutate("/v1/organization/owner-transfer", transferBody, "org-otp-owner-transfer"); code != http.StatusOK || !reflect.DeepEqual(again, transferred) {
		t.Fatal("the transfer's same-key replay changed", code, again.Error)
	}
	var ownerRole, memberRole string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT role FROM organization.memberships WHERE organization_id=$1 AND user_id=$2),(SELECT role FROM organization.memberships WHERE organization_id=$1 AND user_id=$3)`, string(org), string(owner.user), string(member.user)).Scan(&ownerRole, &memberRole); err != nil || ownerRole != "member" || memberRole != "owner" {
		t.Fatal("ownership did not move", ownerRole, memberRole, err)
	}
	if sends != 3 {
		t.Fatal("unexpected OTP step-up sends", sends)
	}
}
