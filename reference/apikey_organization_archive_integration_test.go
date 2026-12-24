//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

const archiveKeysActor = "reference-org-archive-worker"
const archiveKeysNamespace = "reference-org-archive-maintenance"

// TestReferencePostgresOrganizationArchiveRevokesAPIKeysHTTPS archives an
// organization over HTTPS and proves its keys deny verification at once and
// are durably revoked by the post-archive drive, and that the recovery sweep
// finishes an archive whose drive failed.
func TestReferencePostgresOrganizationArchiveRevokesAPIKeysHTTPS(t *testing.T) {
	fixture := &referenceOrganizationArchiveFixture{policy: &referenceOrganizationArchivePolicy{}}
	t.Cleanup(func() {
		if !fixture.proved {
			t.Error("organization archive API-key proof was not completed")
		}
	})
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, organizationLifecycle: true, organizationArchiveKeys: fixture, postgresBaseline: true})
}

type referenceOrganizationArchiveFixture struct {
	policy *referenceOrganizationArchivePolicy
	proved bool
}

// referenceOrganizationArchivePolicy admits the archive revoker's service actor
// and otherwise defers to the organization-key policy. denied withdraws the
// actor, so its post-archive drive fails like a crash would skip it.
type referenceOrganizationArchivePolicy struct{ denied atomic.Bool }

func (p *referenceOrganizationArchivePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == archiveKeysActor {
		const action = "identity.apikey.organization-archive-revoke"
		allow := !p.denied.Load() && string(r.Tenant) == otpTenant && r.Action == action &&
			(r.Resource.Type == "organization" || r.Resource.Type == "identity.request-admission" && r.Resource.ID == action || r.Resource.Type == "identity.anonymous-flow")
		if allow {
			return authorization.Decision{Outcome: authorization.Allow, Revision: c.PolicyRevision}, nil
		}
		return authorization.Decision{Outcome: authorization.Deny, Revision: c.PolicyRevision}, nil
	}
	return (referenceOrganizationKeyPolicy{}).Decide(ctx, c)
}

// proveReferenceOrganizationArchiveKeysSelection refuses an archive revoker
// that cannot be bound: no organization ownership, no organization feature,
// more than one tenant, an invalid batch size, actor, actor namespace or
// retention version. Each would leave the archive observer unbound, and each
// is the same typed composition refusal.
func proveReferenceOrganizationArchiveKeysSelection(t *testing.T, c reference.StoreConfiguration, deps reference.ReferenceDependencies) {
	t.Helper()
	for _, mode := range []string{"user-owned", "no-organization", "tenants", "batch", "actor", "namespace", "retention"} {
		candidate, keys, archive := c, *c.APIKey, *c.APIKey.OrganizationArchive
		candidate.APIKey, keys.OrganizationArchive = &keys, &archive
		switch mode {
		case "user-owned":
			keys.OrganizationOwned = false
		case "no-organization":
			candidate.Organization, candidate.HTTPOrganization = nil, nil
		case "tenants":
			if candidate.DurableAdmission != nil {
				admission := *candidate.DurableAdmission
				admission.Tenants = append(slices.Clone(admission.Tenants), "second-tenant")
				candidate.DurableAdmission = &admission
			} else {
				candidate.Velocity.Tenants = append(slices.Clone(candidate.Velocity.Tenants), "second-tenant")
			}
		case "batch":
			archive.BatchSize = 9
		case "actor":
			archive.ActorID = ""
		case "namespace":
			// The actor's scope must not share the API-key session namespace.
			archive.ActorPolicyNamespace = c.Session.Native.Execution.Profile.PolicyNamespace
		case "retention":
			archive.RetentionPolicyVersion = 0
		}
		graph, err := reference.ComposeStores(candidate, deps)
		if err == nil {
			bounded, stop := context.WithTimeout(context.Background(), time.Second)
			_ = graph.Close(bounded)
			stop()
			t.Fatal("unbindable organization archive revoker accepted", mode)
		}
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || invalid.Field != "reference_api_key_organization_archive" {
			t.Fatalf("organization archive refusal %s: %v, want the reference_api_key_organization_archive input error", mode, err)
		}
	}
}

func configureReferenceOrganizationArchiveKeys(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	configureReferenceAPIKey(t, c, origin)
	c.APIKey.OrganizationOwned, c.HTTPAPIKey.OrganizationOwned = true, true
	c.APIKey.OrganizationArchive = &reference.APIKeyOrganizationArchiveConfiguration{ActorID: archiveKeysActor, ActorPolicyNamespace: archiveKeysNamespace, RetentionPolicyVersion: 1, BatchSize: 1}
}

func (fixture *referenceOrganizationArchiveFixture) prove(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, features reference.FeatureSet, workers reference.WorkerSet, workerConfigs []deliverypg.WorkerConfig, client *http.Client, base, origin string, messages <-chan string, cookies []*http.Cookie, csrf string) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	owner := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	port, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := features.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	// API-key management requires a password bearer session; this cookie graph
	// serves the HTTPS archive. A second graph on the same database signs the
	// same user in by bearer and issues the keys, as the organization-key proof
	// does. It omits the lifecycle feature, whose proofs are cookie-graph only.
	bearerConfig := c
	signin, lifecycle, transport := *c.PasswordSignin, *c.Organization, *c.HTTPOrganization
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	lifecycle.Lifecycle, transport.Archive, transport.Restore = nil, false, false
	bearerConfig.PasswordSignin, bearerConfig.HTTPPasswordSignin = &signin, nil
	bearerConfig.Organization, bearerConfig.HTTPOrganization = &lifecycle, &transport
	bearerConfig.LocalePreferences, bearerConfig.HTTPLocalePreferences = nil, nil
	bearerConfig.PasswordVerification, bearerConfig.HTTPPasswordVerification = nil, nil
	bearerConfig.PasswordChange, bearerConfig.HTTPPasswordChange = nil, nil
	_, bearerFeatures := composeReferenceAPIKeyGraph(t, bearerConfig, deps, workerConfigs)
	if err := bearerFeatures.Initialize(ctx); err != nil {
		t.Fatal("bearer key graph startup", err)
	}
	bearerKeys, err := bearerFeatures.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	creator := referenceAPIKeyBearer(t, ctx, bearerFeatures, bearerConfig, origin, owner.user)
	if _, err := authority.InitializeAuthority(ctx, f.pool.Raw(), authority.AuthorityScope{TenantID: otpTenant, PolicyNamespace: archiveKeysNamespace, SubjectID: archiveKeysActor}, time.Second); err != nil {
		t.Fatal("archive actor authority", err)
	}
	key := func(value string) identity.IdempotencyKey {
		k, err := identity.NewIdempotencyKey([]byte(value))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	type issued struct {
		record  apikey.Record
		request apikey.AtomicVerificationRequest
	}
	setup := func(slug string, n int) (organization.ID, []issued) {
		t.Helper()
		created, err := port.Create(ctx, organization.CreateOperationRequest{Authentication: owner.auth, IdempotencyKey: key(slug + "-create"), Name: "Archive " + slug, Slug: slug, CorrelationID: slug}, "127.0.0.1")
		if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("organization setup", slug, err)
		}
		var out []issued
		for i := range n {
			label := slug + "-key-" + string(rune('a'+i))
			result, err := bearerKeys.CreateOrganization(ctx, apikey.OrganizationCreateRequest{CreateRequest: apikey.CreateRequest{Authentication: creator, IdempotencyKey: key(label), Name: label, Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1"}, OrganizationID: apikey.OrganizationID(created.OrganizationID)})
			if err != nil {
				t.Fatal("organization key issuance", label, err)
			}
			record, ok := result.Record()
			if !ok {
				t.Fatal("issued organization key metadata absent")
			}
			wire, err := result.Reveal()
			if err != nil {
				t.Fatal(err)
			}
			secret, err := apikey.ParseSecret(wire)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, issued{record, apikey.AtomicVerificationRequest{TenantID: otpTenant, ConfigurationID: record.ConfigurationID, ConfigurationRevision: record.ConfigurationRevision, Candidate: record.ID, Secret: secret, RequiredPermissions: []string{"invoice.read"}}})
		}
		return created.OrganizationID, out
	}
	call := func(path string, body any, requestKey string, device []*http.Cookie) (int, []byte, []*http.Cookie) {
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
		if device == nil || path != "/v1/session/preauth-issue" {
			r.Header.Set("Authorization", "Bearer "+owner.auth.Bearer.Token())
		}
		if requestKey != "" {
			r.Header.Set("Idempotency-Key", requestKey)
		}
		if path == "/v1/session/preauth-issue" {
			r.Header.Del("Authorization")
			r.Header.Set("Origin", origin)
		}
		for _, cookie := range device {
			r.AddCookie(cookie)
		}
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		out, readErr := io.ReadAll(io.LimitReader(res.Body, 16385))
		closeErr := res.Body.Close()
		if readErr != nil || closeErr != nil || len(out) > 16384 {
			t.Fatal("archive HTTP response bounds")
		}
		return res.StatusCode, out, res.Cookies()
	}
	code, _, device := call("/v1/session/preauth-issue", map[string]string{"method": "password"}, "", []*http.Cookie{})
	if code != 200 {
		t.Fatal("archive device", code)
	}
	archive := func(org organization.ID, requestKey string) {
		t.Helper()
		code, wire, _ := call("/v1/password/verify", map[string]string{"password": "synthetic-registration-password", "purpose": "identity.password.verify", "action": string(organization.Archive), "audience": "reference-organization-lifecycle"}, "", device)
		var proof passwordhttp.VerificationResponse
		if code != 200 || json.Unmarshal(wire, &proof) != nil || !proof.Verified || proof.Proof == nil {
			t.Fatal("archive action proof", code)
		}
		code, wire, _ = call("/v1/organization/archive", map[string]any{"organizationID": org, "organizationVersion": 1, "reason": "operator-request", "proofID": proof.Proof.ProofID}, requestKey, nil)
		var out organizationhttp.MutationResponse
		if code != 200 || json.Unmarshal(wire, &out) != nil || !out.Committed {
			t.Fatal("HTTPS archive", code, string(wire))
		}
	}
	stored := func(id apikey.KeyID) apikey.KeyStatus {
		t.Helper()
		var status apikey.KeyStatus
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (convert_from(record,'UTF8')::jsonb->>'Status')::int FROM identity_api_keys.keys WHERE tenant_id=$1 AND key_id=$2`, otpTenant, string(id)).Scan(&status); err != nil {
			t.Fatal(err)
		}
		return status
	}
	verifyDenied := func(k issued) {
		t.Helper()
		k.request.AttemptID = apikey.VerificationAttemptID(commandIDForReference(t))
		if out, err := keys.VerifyAndConsume(ctx, k.request); err == nil || out.Result != nil {
			t.Fatal("archived organization's key verified")
		}
	}
	// Post-archive drive: the archive response returns after the best-effort
	// observer revoked every key.
	org, archived := setup("reference-archive-keys", 2)
	for _, k := range archived {
		k.request.AttemptID = apikey.VerificationAttemptID(commandIDForReference(t))
		if out, err := keys.VerifyAndConsume(ctx, k.request); err != nil || out.Result == nil {
			t.Fatal("active organization key did not verify", err)
		}
	}
	archive(org, "reference-archive-keys-archive")
	for _, k := range archived {
		verifyDenied(k)
		if status := stored(k.record.ID); status != apikey.KeyRevoked {
			t.Fatalf("archived organization key stored as %d, want revoked", status)
		}
	}
	// Crash recovery: the drive fails while the actor is withdrawn, the keys
	// already deny, and the recovery sweep later finishes the revocation.
	lost, pending := setup("reference-archive-recovery", 2)
	for _, k := range pending {
		k.request.AttemptID = apikey.VerificationAttemptID(commandIDForReference(t))
		if out, err := keys.VerifyAndConsume(ctx, k.request); err != nil || out.Result == nil {
			t.Fatal("active organization key did not verify before the lost archive", err)
		}
	}
	fixture.policy.denied.Store(true)
	archive(lost, "reference-archive-recovery-archive")
	for _, k := range pending {
		verifyDenied(k)
		if status := stored(k.record.ID); status != apikey.KeyActive {
			t.Fatal("withdrawn drive revoked a key")
		}
	}
	fixture.policy.denied.Store(false)
	sweep, err := features.ReconcileAPIKeyOrganizationArchives(ctx, "", 16)
	if err != nil || sweep.Next != "" || sweep.Revoked != 2 || len(sweep.Failed) != 0 {
		t.Fatalf("recovery sweep: %+v err=%v", sweep, err)
	}
	for _, k := range pending {
		if status := stored(k.record.ID); status != apikey.KeyRevoked {
			t.Fatal("recovery sweep left an archived organization key active")
		}
	}
	if sweep, err := features.ReconcileAPIKeyOrganizationArchives(ctx, "", 16); err != nil || sweep.Next != "" || sweep.Revoked != 0 {
		t.Fatalf("second sweep: %+v err=%v", sweep, err)
	}
	fixture.proved = true
}
