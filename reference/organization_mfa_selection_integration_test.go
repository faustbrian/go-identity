//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresOrganizationMFATeamSelectionHTTPS(t *testing.T) {
	// A TOTP-enrolled owner's completed password/TOTP browser session selects
	// and clears its active team; a factor generation change denies it.
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, mfaEnrollment: true, passwordMFA: true, organizationMFA: true,
		activeStepUp: true, regeneration: true, passwordRecovery: true, organizationTeams: true, organizationMFATeam: true,
	}, true)
}

func proveReferenceOrganizationMFATeamSelectionHTTPS(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	if c.Organization == nil || !c.Organization.ActiveTeamSelection || !c.Organization.ActiveSelection || c.PasswordSignin == nil || c.PasswordSignin.MFA == nil {
		t.Fatal("the MFA team journey requires the password/TOTP graph with active team selection")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	ownerCookies, ownerCSRF := referenceAdminThroughMFAObserved(t, ctx, &transport, base, origin, features, workers, messages, "org-mfa-team-owner", "synthetic-registration-password", nil, nil, true, false, nil,
		func(organizationTestHuman, mfa.FactorID, string) {})
	owner := organizationHumanFromSession(t, ctx, sessions, ownerCookies, ownerCSRF)
	port, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	created, err := port.Create(ctx, organization.CreateOperationRequest{Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "mfa-team-org"), Name: "MFA team sessions", Slug: "mfa-team-sessions", CorrelationID: "mfa-team-setup"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted || created.Receipt.Feature == nil {
		t.Fatal("a password/TOTP owner could not create an organization", err)
	}
	org, orgVersion := created.OrganizationID, created.Receipt.Feature.AfterVersion
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	team := organization.ID(id)
	made, err := port.CreateTeam(ctx, organization.CreateTeamOperationRequest{Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "mfa-team-create"), OrganizationID: org, OrganizationVersion: orgVersion, TeamID: team, Name: "mfa", CorrelationID: "mfa-team-setup"}, "127.0.0.1")
	if err != nil || made.Receipt.Outcome != identity.CommitOutcomeCommitted || made.Receipt.Feature == nil {
		t.Fatal("a password/TOTP owner could not create a team", err)
	}
	orgVersion = made.Receipt.Feature.AfterVersion
	bound, err := port.AddTeamMember(ctx, organization.AddTeamMemberOperationRequest{Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "mfa-team-bind"), OrganizationID: org, OrganizationVersion: orgVersion, TeamID: team, TeamVersion: 1, UserID: owner.user, OrganizationMemberVersion: 1, CorrelationID: "mfa-team-setup"}, "127.0.0.1")
	if err != nil || bound.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("a password/TOTP owner could not join its team", err)
	}
	// Organization selection stays bearer-only: the completed password/TOTP
	// browser session carries CSRF state, so selecting its organization is
	// refused rather than delivered without a replacement synchronizer.
	var suffix bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_constraint WHERE conname='session_record_binding_organization_mfa_password_v1' AND convalidated)`).Scan(&suffix); err != nil || !suffix {
		t.Fatal("the MFA active-selection graph did not install its validated record suffix", err)
	}
	sessionRecord := func() string {
		t.Helper()
		var record string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(record,version::text,state)::text FROM `+pgx.Identifier{c.Session.Native.Execution.Repository.Schema, "sessions"}.Sanitize()+` WHERE tenant_id=$1 AND session_id=$2`, otpTenant, owner.sessionID).Scan(&record); err != nil {
			t.Fatal(err)
		}
		return record
	}
	before := sessionRecord()
	if current, err := port.GetActiveOrganization(ctx, organization.ActiveOrganizationReadRequest{Authentication: owner.auth, CorrelationID: "mfa-cookie-active-get"}); !errors.Is(err, organization.ErrForbidden) || current != (organization.ActiveOrganizationView{}) {
		t.Fatal("a cookie password/TOTP session read an active organization", err)
	}
	chosen, err := port.SetActiveOrganization(ctx, organization.ActiveOrganizationOperationRequest{Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "mfa-cookie-active-set"), SessionID: owner.sessionID, OrganizationID: org, CorrelationID: "mfa-cookie-active-set"}, "127.0.0.1")
	if !errors.Is(err, organization.ErrForbidden) || chosen.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("a cookie password/TOTP session selected an organization", err)
	}
	if sessionRecord() != before {
		t.Fatal("a refused organization selection changed the cookie password/TOTP session")
	}
	set := func(target organization.ID, key string) (int, organization.ID) {
		t.Helper()
		var selected *organization.ID
		if target != "" {
			selected = &target
		}
		body, err := json.Marshal(struct {
			TeamID *organization.ID `json:"teamID"`
		}{selected})
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/organization/team/active-set", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		req.Header.Set("Idempotency-Key", key)
		req.Header.Set("X-CSRF-Token", owner.csrf)
		req.AddCookie(owner.cookies[0])
		response, err := transport.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 8193))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 8192 || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || bytes.Contains(wire, []byte(owner.cookies[0].Value)) {
			t.Fatal("active-team response custody")
		}
		var out struct {
			TeamID *organization.ID `json:"teamID"`
		}
		if response.StatusCode != http.StatusOK {
			return response.StatusCode, ""
		}
		if json.Unmarshal(wire, &out) != nil {
			t.Fatal("active-team response schema")
		}
		if out.TeamID == nil {
			return response.StatusCode, ""
		}
		return response.StatusCode, *out.TeamID
	}
	if code, selected := set(team, "mfa-team-select"); code != http.StatusOK || selected != team {
		t.Fatal("a password/TOTP session could not select its team", code)
	}
	if code, selected := set("", "mfa-team-clear"); code != http.StatusOK || selected != "" {
		t.Fatal("a password/TOTP session could not clear its team", code)
	}
	preference := func() string {
		t.Helper()
		var row string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(preference_version::text,COALESCE(team_id,''))::text FROM `+pgx.Identifier{c.Session.Native.Execution.Repository.Schema, "team_selections"}.Sanitize()+` WHERE tenant_id=$1 AND session_id=$2`, otpTenant, owner.sessionID).Scan(&row); err != nil {
			t.Fatal(err)
		}
		return row
	}
	cleared := preference()
	if cleared != `["2", ""]` {
		t.Fatal("the cleared team preference is not the second native revision", cleared)
	}
	// A factor generation change ends the session's factor authority, so the
	// next selection is denied rather than downgraded to single-factor.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(owner.user)); err != nil {
		t.Fatal(err)
	}
	if code, _ := set(team, "mfa-team-after-factor-change"); code != http.StatusForbidden {
		t.Fatal("a password/TOTP session was not forbidden after its factor generation changed", code)
	}
	if preference() != cleared {
		t.Fatal("a refused password/TOTP team selection wrote a preference")
	}
}
