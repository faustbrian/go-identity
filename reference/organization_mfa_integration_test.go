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
	"time"

	proofauth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
)

func TestReferencePostgresOrganizationMFAHTTPS(t *testing.T) {
	// Organizations and password/TOTP sign-in share one graph: a completed
	// TOTP session and a single-factor password session both mutate
	// organizations over HTTPS.
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, mfaEnrollment: true, passwordMFA: true, organizationMFA: true,
		activeStepUp: true, regeneration: true, passwordRecovery: true,
	}, true)
}

// proveReferenceOrganizationMFAHTTPS drives real organization mutations with
// a genuine password/TOTP session and a genuine single-factor session, then
// shows the TOTP session denied once its factor authority moved.
func proveReferenceOrganizationMFAHTTPS(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, deps reference.ReferenceDependencies, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	// The single-factor organization profiles stay refused in an MFA graph.
	for name, alter := range map[string]func(*reference.OrganizationConfiguration){
		"active selection": func(o *reference.OrganizationConfiguration) { o.ActiveSelection = true },
		"active team":      func(o *reference.OrganizationConfiguration) { o.ActiveTeamSelection = true },
		"owner transfer": func(o *reference.OrganizationConfiguration) {
			o.OwnerTransfer = &reference.OrganizationOwnerTransferConfiguration{}
		},
		"lifecycle": func(o *reference.OrganizationConfiguration) {
			o.Lifecycle = &reference.OrganizationLifecycleConfiguration{}
		},
		"deletion": func(o *reference.OrganizationConfiguration) {
			o.Deletion = &reference.OrganizationDeletionConfiguration{}
		},
	} {
		candidate, selected := c, *c.Organization
		alter(&selected)
		candidate.Organization = &selected
		graph, err := reference.ComposeStores(candidate, deps)
		if err == nil {
			bounded, cancel := context.WithTimeout(context.Background(), time.Second)
			_ = graph.Close(bounded)
			cancel()
			t.Fatal("an MFA graph selected a single-factor organization profile", name)
		}
		if invalid, ok := errors.AsType[identity.InvalidInputError](err); !ok || invalid.Field != "reference_organization_profile" {
			t.Fatal("an MFA graph refused a single-factor organization profile for another reason", name, err)
		}
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	// Take a genuine step-up proof right after the owner's TOTP sign-in, while
	// its next code is current; the later recovery-code regeneration spends it.
	var regenerationProof proofauth.ReauthenticationProof
	ownerCookies, ownerCSRF := referenceAdminThroughMFAObserved(t, ctx, &transport, base, origin, features, workers, messages, "org-mfa-owner", "synthetic-registration-password", nil, nil, true, false, nil,
		func(human organizationTestHuman, factor mfa.FactorID, code string) {
			_, regenerationProof = prepareReferenceNativeTOTPProofOrigin(t, ctx, f, features, human, factor, code, origin)
		})
	owner := organizationHumanFromSession(t, ctx, sessions, ownerCookies, ownerCSRF)
	plain := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "org-mfa-plain")
	member := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "org-mfa-member")
	mutate := func(h organizationTestHuman, path string, body map[string]any, key string) (int, organizationhttp.MutationResponse) {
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
	code, created := mutate(owner, "/v1/organization/create", map[string]any{"name": "MFA Organization", "slug": "mfa-organization"}, "org-mfa-create")
	if code != http.StatusOK || !created.Committed || created.OrganizationID == "" {
		t.Fatal("a password/TOTP session could not create an organization", code, created.Error)
	}
	org := created.OrganizationID
	code, added := mutate(owner, "/v1/organization/member/add", map[string]any{"organizationID": org, "userID": member.user, "role": string(organization.RoleMember), "organizationVersion": created.AfterVersion, "memberVersion": 0}, "org-mfa-add")
	if code != http.StatusOK || !added.Committed || added.MemberID != member.user {
		t.Fatal("a password/TOTP session could not add a member", code, added.Error)
	}
	if code, own := mutate(plain, "/v1/organization/create", map[string]any{"name": "Plain Organization", "slug": "plain-organization"}, "org-mfa-plain-create"); code != http.StatusOK || !own.Committed {
		t.Fatal("a single-factor session could not create an organization in the MFA graph", code, own.Error)
	}
	code, renamed := mutate(owner, "/v1/organization/update", map[string]any{"organizationID": org, "organizationVersion": added.AfterVersion, "name": "Renamed", "slug": "mfa-organization"}, "org-mfa-rename")
	if code != http.StatusOK || !renamed.Committed {
		t.Fatal("a password/TOTP session could not update its organization", code, renamed.Error)
	}
	// The owner replaces its recovery codes through the real regeneration
	// owner, which moves the account's factor authority. The session still
	// carries the generation it completed with.
	authority := func() string {
		t.Helper()
		var version string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT version::text FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(owner.user)).Scan(&version); err != nil {
			t.Fatal("read the owner's factor authority", err)
		}
		return version
	}
	before := authority()
	proveReferenceRecoveryRegeneration(t, ctx, f, features, ownerCookies[0].Value, ownerCSRF, origin, regenerationProof, &transport, base, ownerCookies[0].Name)
	if authority() == before {
		t.Fatal("recovery-code regeneration did not move the owner's factor authority")
	}
	if code, stale := mutate(owner, "/v1/organization/update", map[string]any{"organizationID": org, "organizationVersion": renamed.AfterVersion, "name": "Renamed again", "slug": "mfa-organization"}, "org-mfa-stale"); code != http.StatusForbidden || stale.Committed {
		t.Fatal("a password/TOTP session with a stale factor authority was not refused", code, stale.Error)
	}
}
