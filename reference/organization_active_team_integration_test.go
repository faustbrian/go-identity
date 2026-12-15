//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresOrganizationActiveTeamHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		organization: true, organizationTeams: true, organizationActiveTeam: true, postgresBaseline: true,
	})
}

// Registration, verified password signin, stored browser synchronizers, native
// organization/team setup and every protected write use the real public owners.
// The existing bearer active-organization and completed-MFA read graphs are
// different profiles; neither is substituted for this ordinary cookie profile.
func proveReferenceOrganizationActiveTeam(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, features reference.FeatureSet, workerConfigs []deliverypg.WorkerConfig, config reference.ReferenceConfig, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string), toolkit *referenceOrganizationActiveTeamToolkit) {
	t.Helper()
	if c.Organization == nil || !c.Organization.ActiveTeamSelection || c.HTTPOrganization == nil || !c.HTTPOrganization.ActiveTeamSet || c.PasswordSignin == nil || c.PasswordSignin.MFA != nil {
		t.Fatal("active-team journey requires the explicitly selected native ordinary-password cookie graph")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	owner := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	siblingCookies, siblingCSRF := fresh()
	sibling := organizationHumanFromSession(t, ctx, sessions, siblingCookies, siblingCSRF)
	if owner.user != sibling.user || owner.sessionID == sibling.sessionID || owner.cookies[0].Value == sibling.cookies[0].Value {
		t.Fatal("active-team journey requires two genuine independent browser sessions of the same human")
	}
	observeCookie := func(h organizationTestHuman) session.SessionSpec {
		t.Helper()
		token, err := session.ParseToken(h.cookies[0].Value)
		if err != nil {
			t.Fatal(err)
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		observed, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
		if err != nil || !observed.Authenticated || observed.ValidateAt(time.Now()) != nil {
			t.Fatal("genuine original cookie is not currently authenticated", err)
		}
		spec, err := observed.Session.Bindings()
		if err != nil || spec.SessionID != h.sessionID || spec.UserID != h.user || spec.Authentication.Kind != session.AuthenticationVerified || spec.Authentication.Proof.Method != "password" {
			t.Fatal("cookie observation changed the original human, session or supported authentication profile", err)
		}
		if _, err := observed.Session.CSRFState().Bindings(); err != nil {
			t.Fatal("genuine browser session has no original stored synchronizer", err)
		}
		vector, err := spec.Authority.Bindings()
		if err != nil || vector.Organization.Present {
			t.Fatal("unique current team membership must be resolved without a supplied or preselected organization", err)
		}
		return spec
	}
	original, siblingOriginal := observeCookie(owner), observeCookie(sibling)
	port, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	created, err := port.Create(ctx, organization.CreateOperationRequest{
		Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "active-team-org"), Name: "Active team sessions", Slug: "active-team-sessions", CorrelationID: "active-team-setup",
	}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted || created.Receipt.Feature == nil {
		t.Fatal("native active-team organization setup failed", err)
	}
	org, orgVersion := created.OrganizationID, created.Receipt.Feature.AfterVersion
	createTeam := func(name string) organization.ID {
		t.Helper()
		id, err := identity.NewSubjectID()
		if err != nil {
			t.Fatal(err)
		}
		team := organization.ID(id)
		created, err := port.CreateTeam(ctx, organization.CreateTeamOperationRequest{
			Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "active-team-create-"+name),
			OrganizationID: org, OrganizationVersion: orgVersion, TeamID: team, Name: name, CorrelationID: "active-team-setup",
		}, "127.0.0.1")
		if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted || created.Receipt.Feature == nil || created.Receipt.Feature.AfterVersion != orgVersion+1 {
			t.Fatal("native team creation failed", err)
		}
		orgVersion = created.Receipt.Feature.AfterVersion
		bound, err := port.AddTeamMember(ctx, organization.AddTeamMemberOperationRequest{
			Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "active-team-bind-"+name), OrganizationID: org,
			OrganizationVersion: orgVersion, TeamID: team, TeamVersion: 1, UserID: owner.user, OrganizationMemberVersion: 1,
			CorrelationID: "active-team-setup",
		}, "127.0.0.1")
		if err != nil || bound.Receipt.Outcome != identity.CommitOutcomeCommitted || bound.Receipt.Feature == nil || bound.Receipt.Feature.AfterVersion != orgVersion+1 {
			t.Fatal("native compatible organization/team membership failed", err)
		}
		orgVersion = bound.Receipt.Feature.AfterVersion
		return team
	}
	firstTeam, secondTeam := createTeam("first"), createTeam("second")

	// These bounded primary-key reads are assertions on the real protected
	// writer, not a second selection or authentication authority.
	sessionTable := pgx.Identifier{c.Session.Native.Execution.Repository.Schema, "sessions"}.Sanitize()
	preferenceTable := pgx.Identifier{c.Session.Native.Execution.Repository.Schema, "team_selections"}.Sanitize()
	type preferenceRow struct {
		version, generation string
		organization, team  string
	}
	readPreference := func(id string) preferenceRow {
		t.Helper()
		var row preferenceRow
		err := f.pool.Raw().QueryRow(ctx, `SELECT preference_version::text,session_version::text,COALESCE(organization_id,''),COALESCE(team_id,'') FROM `+preferenceTable+` WHERE tenant_id=$1 AND session_id=$2`, otpTenant, id).
			Scan(&row.version, &row.generation, &row.organization, &row.team)
		if errors.Is(err, pgx.ErrNoRows) {
			return preferenceRow{}
		}
		if err != nil {
			t.Fatal("read exact session-owned preference", err)
		}
		return row
	}
	expectPreference := func(spec session.SessionSpec, team organization.ID, version uint64) {
		t.Helper()
		want := preferenceRow{}
		if version != 0 {
			want.version, want.generation = strconv.FormatUint(version, 10), strconv.FormatUint(spec.Version, 10)
			if team != "" {
				want.organization, want.team = string(org), string(team)
			}
		}
		if readPreference(spec.SessionID) != want {
			t.Fatal("exact native preference changed its resolved organization, team, revision or original generation")
		}
	}
	readSession := func(id string) string {
		t.Helper()
		var record string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(record,version::text,family_version::text,state,expires_at)::text FROM `+sessionTable+` WHERE tenant_id=$1 AND session_id=$2`, otpTenant, id).Scan(&record); err != nil {
			t.Fatal("read original native session and lifetime", err)
		}
		return record
	}
	beforeOwner, beforeSibling := readSession(owner.sessionID), readSession(sibling.sessionID)
	expectPreference(original, "", 0)
	expectPreference(siblingOriginal, "", 0)
	browser := *client
	browser.Jar = nil
	call := func(h organizationTestHuman, team organization.ID, key, transport, proof string) (int, organization.ID) {
		t.Helper()
		var selected *organization.ID
		if team != "" {
			selected = &team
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
		if proof != "" {
			req.Header.Set("X-CSRF-Token", proof)
		}
		switch transport {
		case "original cookie":
			req.AddCookie(h.cookies[0])
		case "bearer only":
			req.Header.Set("Authorization", "Bearer "+h.cookies[0].Value)
		case "no credential":
		default:
			t.Fatal("unknown acceptance transport")
		}
		response, err := browser.Do(req)
		if err != nil {
			t.Fatal("real active-team HTTPS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 8193))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 8192 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("active-team response lost real TLS, bounds, privacy or original-cookie custody")
		}
		for _, secret := range []string{owner.cookies[0].Value, sibling.cookies[0].Value, owner.csrf, sibling.csrf, key} {
			if secret != "" && bytes.Contains(wire, []byte(secret)) {
				t.Fatal("active-team response disclosed original custody or key")
			}
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(wire, &fields) != nil || len(fields) != 1 {
			t.Fatal("active-team response is not a closed single-field projection")
		}
		if response.StatusCode != http.StatusOK {
			if _, present := fields["error"]; !present {
				t.Fatal("denied active-team response projected a selection")
			}
			return response.StatusCode, ""
		}
		raw, present := fields["teamID"]
		if !present || json.Unmarshal(raw, &selected) != nil {
			t.Fatal("active-team success did not return typed teamID or explicit null")
		}
		if selected == nil {
			return response.StatusCode, ""
		}
		if _, err := identity.ParseSubjectID(string(*selected)); err != nil {
			t.Fatal("native selected team is not canonical", err)
		}
		return response.StatusCode, *selected
	}
	set := func(h organizationTestHuman, target organization.ID, key string, want organization.ID) {
		t.Helper()
		if code, selected := call(h, target, key, "original cookie", h.csrf); code != http.StatusOK || selected != want {
			t.Fatal("real protected active-team selection returned the wrong current preference", code)
		}
	}
	set(owner, firstTeam, "active-team-select-first", firstTeam)
	expectPreference(original, firstTeam, 1)
	expectPreference(siblingOriginal, "", 0)
	set(sibling, firstTeam, "active-team-sibling", firstTeam)
	set(owner, secondTeam, "active-team-switch", secondTeam)
	expectPreference(original, secondTeam, 2)
	expectPreference(siblingOriginal, firstTeam, 1)
	set(owner, firstTeam, "active-team-select-first", secondTeam)
	expectPreference(original, secondTeam, 2)
	expectPreference(siblingOriginal, firstTeam, 1)
	set(owner, "", "active-team-clear", "")
	expectPreference(original, "", 3)
	expectPreference(siblingOriginal, firstTeam, 1)
	for _, denial := range []struct{ transport, proof, key string }{
		{"bearer only", owner.csrf, "active-team-no-bearer-fallback"},
		{"no credential", owner.csrf, "active-team-no-cookie-fallback"},
		{"original cookie", "", "active-team-missing-synchronizer"},
		{"original cookie", sibling.csrf, "active-team-other-session-synchronizer"},
	} {
		if code, _ := call(owner, secondTeam, denial.key, denial.transport, denial.proof); code < 400 {
			t.Fatal("active-team operation fell back from its exact original cookie and stored synchronizer")
		}
		expectPreference(original, "", 3)
		expectPreference(siblingOriginal, firstTeam, 1)
	}
	if readSession(owner.sessionID) != beforeOwner || readSession(sibling.sessionID) != beforeSibling {
		t.Fatal("team preference mutated, rotated or renewed an original session or its sibling")
	}
	observeCookie(owner)
	observeCookie(sibling)

	// Native support alone must not advertise or expose an unselected endpoint.
	unselected := c
	httpSelection := *c.HTTPOrganization
	httpSelection.ActiveTeamSet = false
	unselected.HTTPOrganization = &httpSelection
	_, disabled := composeReferenceAPIKeyGraph(t, unselected, deps, workerConfigs)
	if err := disabled.Initialize(ctx); err != nil {
		t.Fatal("initialize native graph without active-team HTTP selection", err)
	}
	server, err := reference.NewServer(config, deps, disabled)
	if err != nil {
		t.Fatal("compose graph with active-team HTTP unselected", err)
	}
	for _, operation := range server.OpenAPI().Operations() {
		if operation.Record.OperationID == string(organization.TeamActiveSet) {
			t.Fatal("unselected active-team endpoint was advertised")
		}
	}
	api := httptest.NewTLSServer(server.Handler())
	defer api.Close()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, api.URL+"/v1/organization/team/active-set", bytes.NewBufferString(`{"teamID":null}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	// This second TLS listener has its own origin. Reach the router instead
	// of making the cross-origin guard stand in for proof that no route mounts.
	request.Header.Set("Origin", api.URL)
	request.Header.Set("X-CSRF-Token", owner.csrf)
	request.Header.Set("Idempotency-Key", "active-team-unselected")
	request.AddCookie(owner.cookies[0])
	response, err := api.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	if err := response.Body.Close(); err != nil || response.StatusCode != http.StatusNotFound || len(response.Cookies()) != 0 {
		t.Fatal("unselected active-team HTTP route did not return 404 without credentials", response.StatusCode, err)
	}
	expectPreference(original, "", 3)
	expectPreference(siblingOriginal, firstTeam, 1)
	if proveReferenceOrganizationActiveTeamToolkit(t, ctx, client, base, origin, owner, firstTeam, secondTeam, toolkit) {
		expectPreference(original, "", 6)
		expectPreference(siblingOriginal, firstTeam, 1)
		if readSession(owner.sessionID) != beforeOwner || readSession(sibling.sessionID) != beforeSibling {
			t.Fatal("external team dialog changed the original session or its sibling")
		}
	}
}
