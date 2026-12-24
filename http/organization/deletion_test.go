package organizationhttp_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	organization "github.com/faustbrian/go-organization"
)

// This native-port fixture proves transport custody, not the signed proof,
// the retained plan or the durable admission. The PostgreSQL owner and the
// Reference HTTPS proof prove those.
type deletionPort struct {
	*ownerTransferPort
	planRequest   organization.DeletionPlanKey
	planVersion   uint64
	planErr       error
	planChange    func(*organization.DeletionPlanSpec)
	deleteRequest organizationhttp.DeletionOperationRequest
	deleteErr     error
	cascade       *organization.LifecycleCascadeResult
	cascadeChange func(**organization.LifecycleCascadeResult)
	planKey       identity.IdempotencyKey
}

var deletionArchivedAt = time.Date(2026, 9, 1, 8, 0, 0, 0, time.UTC)

func (p *deletionPort) RetainDeletionPlan(ctx context.Context, r organizationhttp.DeletionPlanOperationRequest) (organization.DeletionPlan, error) {
	p.calls++
	p.planRequest, p.planVersion, p.planKey = r.Key, r.OrganizationVersion, r.IdempotencyKey
	p.request.Authentication = r.Authentication
	if p.planErr != nil {
		return organization.DeletionPlan{}, p.planErr
	}
	if _, ok := ctx.Deadline(); !ok || r.Proof != p.proof {
		return organization.DeletionPlan{}, organization.ErrForbidden
	}
	spec := organization.DeletionPlanSpec{Key: r.Key, OrganizationVersion: r.OrganizationVersion, ProfileVersion: 1, ArchivedAt: deletionArchivedAt, ConsumerManifestVersion: "manifest-v1", Consumers: []organization.DeletionConsumerContract{{ID: "organization", Version: 1}}}
	if p.planChange != nil {
		p.planChange(&spec)
	}
	return organization.NewDeletionPlan(spec)
}

func (p *deletionPort) Delete(ctx context.Context, r organizationhttp.DeletionOperationRequest, network string) (organization.StoreResult, *organization.LifecycleCascadeResult, error) {
	p.deleteRequest = r
	p.calls++
	p.native.network = network
	out, err := p.native.mutation(ctx, organization.Delete, r.Authentication, r.OrganizationID, "user-a")
	cascade := p.cascade
	if out.Receipt.Outcome == identity.CommitOutcomeCommitted {
		out.Receipt.Feature.BeforeVersion, out.Receipt.Feature.AfterVersion = r.OrganizationVersion, r.OrganizationVersion+1
		if cascade == nil {
			cascade = &organization.LifecycleCascadeResult{CascadeID: "BBBBBBBBBBBBBBBBBBBBBQ", Generation: 1, Status: organization.CascadeDeletionPending}
		}
	}
	if p.change != nil {
		p.change(&out)
	}
	if p.cascadeChange != nil {
		p.cascadeChange(&cascade)
	}
	if p.deleteErr != nil {
		return out, nil, p.deleteErr
	}
	return out, cascade, err
}

var deletionDigest = base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

const deletionPlanBody = `{"organizationID":"organization-a","organizationVersion":7,"proofID":"AAAAAAAAAAAAAAAAAAAAAQ"}`

func deletionBody() string {
	return `{"organizationID":"organization-a","organizationVersion":7,"planDigest":"` + deletionDigest + `","reason":"operator-request","proofID":"AAAAAAAAAAAAAAAAAAAAAQ"}`
}

func deletionFixture(t testing.TB, op organization.Operation) (*fixture, *deletionPort, http.Handler) {
	t.Helper()
	f := newFixture(t)
	p := &deletionPort{ownerTransferPort: &ownerTransferPort{native: f.port, proof: auth.ReauthenticationProof{Proof: auth.Proof{ID: "AAAAAAAAAAAAAAAAAAAAAQ", Tenant: "tenant-a", Subject: "user-a", Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: "identity.password.verify", Audience: "organization-lifecycle", IssuedAt: f.now.Add(-time.Minute), ExpiresAt: f.now.Add(time.Minute)}, SessionID: "session-a", SessionVersion: 1, Action: string(organization.Delete)}}}
	f.c.Service, f.c.SafeRate, f.c.Invitations = nil, nil, nil
	f.c.LifecycleProofs, f.c.LifecycleAudience = p, "organization-lifecycle"
	f.c.DeletionCascadeKey = [32]byte{7}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{deletionFeature(t, f.c, p, op)}})
	if err != nil {
		t.Fatal(err)
	}
	return f, p, h
}

func deletionFeature(t testing.TB, c organizationhttp.Config, p *deletionPort, op organization.Operation) identityhttp.Feature {
	t.Helper()
	selected := organizationhttp.FeatureConfig{Config: c}
	if op == organizationhttp.DeletionPlan {
		selected.Config.DeletionPlanner, selected.DeletionPlan = p, true
	} else {
		selected.Config.Deleter, selected.Delete = p, true
	}
	feature, err := organizationhttp.NewFeature(selected)
	if err != nil {
		t.Fatal(err)
	}
	return feature
}

func deletionRequest(f *fixture, op organization.Operation, body string) *http.Request {
	if op == organizationhttp.DeletionPlan {
		return request(f, "/v1/organization/deletion-plan", body, true)
	}
	return request(f, "/v1/organization/delete", body, true)
}

func TestDeletionPlanDerivesTheKeyAndProjectsTheRetainedPlan(t *testing.T) {
	f, p, h := deletionFixture(t, organizationhttp.DeletionPlan)
	w := serve(t, h, deletionRequest(f, organizationhttp.DeletionPlan, deletionPlanBody))
	var out organizationhttp.DeletionPlanResponse
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatal("retained plan lost", w.Code, w.Body.String())
	}
	if p.calls != 1 || p.lookups != 1 || p.planVersion != 7 || p.planRequest.TenantID != "tenant-a" || p.planRequest.OrganizationID != "organization-a" || p.planRequest.Generation != 1 || p.request.Authentication.Bearer.Token() != f.wire || f.rate.calls != 1 {
		t.Fatal("plan intent or authority custody changed")
	}
	key, _ := identity.NewIdempotencyKey([]byte("original-key"))
	a, _ := key.Digest([32]byte{1})
	b, _ := p.planKey.Digest([32]byte{1})
	if a != b {
		t.Fatal("original key changed")
	}
	if out.OrganizationID != "organization-a" || out.OrganizationVersion != 7 || out.CascadeID != p.planRequest.CascadeID || out.Generation != 1 || len(out.PlanDigest) != 43 || !out.ArchivedAt.Equal(deletionArchivedAt) || !out.RestoreEligibleAt.Equal(deletionArchivedAt.Add(organization.DeletionRestoreWindow)) {
		t.Fatal("plan projection changed", out)
	}
	// The same key and organization derive the same plan key; another key or
	// organization derives another.
	first := p.planRequest
	serve(t, h, deletionRequest(f, organizationhttp.DeletionPlan, deletionPlanBody))
	if p.planRequest != first {
		t.Fatal("a keyed retry derived another plan key")
	}
	r := deletionRequest(f, organizationhttp.DeletionPlan, deletionPlanBody)
	r.Header.Set("Idempotency-Key", "other-key")
	serve(t, h, r)
	if p.planRequest.CascadeID == first.CascadeID {
		t.Fatal("another request key derived the same cascade")
	}
	for _, private := range []string{f.wire, string(p.proof.Proof.ID), "original-key"} {
		if strings.Contains(w.Body.String(), private) {
			t.Fatal("credential or key escaped")
		}
	}
}

func TestDeletionPlanRefusesAPlanForAnotherKeyOrVersion(t *testing.T) {
	for _, mode := range []string{"key", "version", "conflict", "forbidden", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			f, p, h := deletionFixture(t, organizationhttp.DeletionPlan)
			want := 503
			switch mode {
			case "key":
				p.planChange = func(s *organization.DeletionPlanSpec) { s.Key.Generation = 2 }
			case "version":
				p.planChange = func(s *organization.DeletionPlanSpec) { s.OrganizationVersion = 8 }
			case "conflict":
				p.planErr, want = organization.ErrConflict, 409
			case "forbidden":
				p.planErr, want = organization.ErrForbidden, 403
			case "unavailable":
				p.planErr = errors.New("private diagnostic")
			}
			w := serve(t, h, deletionRequest(f, organizationhttp.DeletionPlan, deletionPlanBody))
			if w.Code != want || strings.Contains(w.Body.String(), "planDigest") || strings.Contains(w.Body.String(), "private") {
				t.Fatal("unsafe plan response", w.Code, w.Body.String())
			}
		})
	}
}

func TestDeletionAdmitsTheCitedPlanAndReportsItsCascade(t *testing.T) {
	f, p, h := deletionFixture(t, organization.Delete)
	w := serve(t, h, deletionRequest(f, organization.Delete, deletionBody()))
	var out organizationhttp.MutationResponse
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Committed || out.BeforeVersion != 7 || out.AfterVersion != 8 || out.Recovery == nil {
		t.Fatal("deletion receipt lost", w.Code, w.Body.String())
	}
	if out.Cascade == nil || out.Cascade.CascadeID != "BBBBBBBBBBBBBBBBBBBBBQ" || out.Cascade.Generation != 1 || out.Cascade.Status != "deletion-pending" {
		t.Fatal("deletion cascade lost", out.Cascade)
	}
	want := [32]byte{}
	copy(want[:], "0123456789abcdef0123456789abcdef")
	r := p.deleteRequest
	if p.calls != 1 || p.lookups != 1 || r.Proof != p.proof || r.OrganizationID != "organization-a" || r.OrganizationVersion != 7 || r.PlanDigest != want || r.Reason != "operator-request" || r.Authentication.Bearer.Token() != f.wire || p.native.network != "198.51.100.7" || f.rate.calls != 1 {
		t.Fatal("deletion intent or authority custody changed")
	}
	for _, private := range []string{f.wire, string(p.proof.Proof.ID), deletionDigest, "operator-request"} {
		if strings.Contains(w.Body.String(), private) {
			t.Fatal("credential, digest or reason escaped")
		}
	}
}

func TestDeletionMapsHoldRefusalsAndStalePlans(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code int
		body string
	}{{organization.ErrHoldUninitialized, 409, "hold_uninitialized"}, {organization.ErrForbidden, 403, "forbidden"}, {organization.ErrConflict, 409, "conflict"}} {
		t.Run(tc.body, func(t *testing.T) {
			f, p, h := deletionFixture(t, organization.Delete)
			f.port.outcome = identity.CommitOutcomeNotCommitted
			p.deleteErr = tc.err
			w := serve(t, h, deletionRequest(f, organization.Delete, deletionBody()))
			var out organizationhttp.MutationResponse
			if w.Code != tc.code || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Error != tc.body || out.Committed || out.Cascade != nil {
				t.Fatal("deletion refusal not typed", w.Code, w.Body.String())
			}
		})
	}
}

func TestDeletionWithholdsAnInconsistentCascade(t *testing.T) {
	for _, mode := range []string{"missing", "status", "limitation", "uncommitted"} {
		t.Run(mode, func(t *testing.T) {
			f, p, h := deletionFixture(t, organization.Delete)
			switch mode {
			case "missing":
				p.cascadeChange = func(c **organization.LifecycleCascadeResult) { *c = nil }
			case "status":
				p.cascadeChange = func(c **organization.LifecycleCascadeResult) { (*c).Status = organization.CascadeDeleted }
			case "limitation":
				p.cascadeChange = func(c **organization.LifecycleCascadeResult) {
					(*c).ExternalLimitations = []organization.CascadeExternalLimitation{{}}
				}
			case "uncommitted":
				f.port.outcome = identity.CommitOutcomeUnknown
				p.cascade = &organization.LifecycleCascadeResult{CascadeID: "BBBBBBBBBBBBBBBBBBBBBQ", Generation: 1, Status: organization.CascadeDeletionPending}
			}
			w := serve(t, h, deletionRequest(f, organization.Delete, deletionBody()))
			var out organizationhttp.MutationResponse
			if w.Code != http.StatusServiceUnavailable || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Cascade != nil || out.Committed || out.CommitOutcome != "unknown" || out.Recovery == nil || out.AfterVersion != 0 {
				t.Fatal("inconsistent cascade not reported as unknown with recovery", w.Code, w.Body.String())
			}
		})
	}
}

func TestDeletionClosedInputAndProofFences(t *testing.T) {
	for _, op := range []organization.Operation{organizationhttp.DeletionPlan, organization.Delete} {
		body := deletionPlanBody
		if op == organization.Delete {
			body = deletionBody()
		}
		malformed := []string{`{}`, `null`, strings.Replace(body, `"organizationVersion":7`, `"organizationVersion":18446744073709551615`, 1), strings.Replace(body, `"proofID":"AAAAAAAAAAAAAAAAAAAAAQ"`, `"proofID":"short"`, 1), strings.Replace(body, `"organizationID":"organization-a"`, `"organizationID":"organization-a","cascadeID":"AAAAAAAAAAAAAAAAAAAAAQ"`, 1)}
		if op == organization.Delete {
			malformed = append(malformed, strings.Replace(body, deletionDigest, deletionDigest[:42], 1), strings.Replace(body, deletionDigest, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 1), strings.Replace(body, deletionDigest, deletionDigest[:42]+"B", 1), strings.Replace(body, `"reason":"operator-request"`, `"reason":"bad reason"`, 1))
		}
		for _, b := range malformed {
			f, p, h := deletionFixture(t, op)
			if w := serve(t, h, deletionRequest(f, op, b)); w.Code != 400 || p.calls != 0 || p.lookups != 0 {
				t.Fatal("malformed deletion reached authority", op, w.Code, b)
			}
		}
		for _, mode := range []string{"key", "cookie", "action", "audience", "tenant", "actor", "unknown"} {
			f, p, h := deletionFixture(t, op)
			r := deletionRequest(f, op, body)
			want := 403
			switch mode {
			case "key":
				r.Header.Del("Idempotency-Key")
				want = 400
			case "cookie":
				// An ambient cookie is never authority on the bearer profile.
				r.Header.Del("Authorization")
				r.AddCookie(&http.Cookie{Name: "__Host-session", Value: fakedCookie})
				want = 400
			case "action":
				p.proof.Action = string(organization.Archive)
			case "audience":
				p.proof.Proof.Audience = "other"
			case "tenant":
				p.proof.Proof.Tenant = "other"
			case "actor":
				p.proof.Proof.Subject = "other"
			case "unknown":
				p.proofErr = auth.ErrInvalidProof
			}
			if w := serve(t, h, r); w.Code != want || p.calls != 0 || want == 400 && (p.lookups != 0 || f.reads.Load() != 0) {
				t.Fatal("deletion proof fence", op, mode, w.Code)
			}
		}
	}
}

func TestDeletionRequiresSelectedOwnersAndDocumentsTheWire(t *testing.T) {
	for _, op := range []organization.Operation{organizationhttp.DeletionPlan, organization.Delete} {
		for _, mode := range []string{"port", "proofs", "audience", "rate", "cascade-key"} {
			f, p, _ := deletionFixture(t, op)
			selected := organizationhttp.FeatureConfig{Config: f.c, DeletionPlan: op == organizationhttp.DeletionPlan, Delete: op == organization.Delete}
			selected.Config.DeletionPlanner, selected.Config.Deleter = p, p
			switch mode {
			case "port":
				selected.Config.DeletionPlanner, selected.Config.Deleter = nil, nil
			case "proofs":
				selected.Config.LifecycleProofs = nil
			case "audience":
				selected.Config.LifecycleAudience = ""
			case "rate":
				selected.Config.AdminRate = nil
			case "cascade-key":
				if op != organizationhttp.DeletionPlan {
					continue
				}
				selected.Config.DeletionCascadeKey = [32]byte{}
			}
			if _, err := organizationhttp.NewFeature(selected); err == nil {
				t.Fatal("missing deletion dependency accepted", op, mode)
			}
		}
		f, p, _ := deletionFixture(t, op)
		h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Deletion", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{deletionFeature(t, f.c, p, op)}})
		if err != nil {
			t.Fatal(err)
		}
		body := deletionPlanBody
		if op == organization.Delete {
			body = deletionBody()
		}
		r := deletionRequest(f, op, body)
		w := serve(t, h, r)
		assertWireResponse(t, doc.JSON(), r, w)
		if len(doc.Operations()) != 1 || !strings.Contains(string(doc.JSON()), `"proofID"`) {
			t.Fatal("deletion schema missing", op)
		}
	}
}

func TestDeletionPlanCascadeDependsOnTheDeploymentSecret(t *testing.T) {
	f, p, h := deletionFixture(t, organizationhttp.DeletionPlan)
	serve(t, h, deletionRequest(f, organizationhttp.DeletionPlan, deletionPlanBody))
	first := p.planRequest.CascadeID
	other, q, _ := deletionFixture(t, organizationhttp.DeletionPlan)
	other.c.DeletionCascadeKey = [32]byte{8}
	h2, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{deletionFeature(t, other.c, q, organizationhttp.DeletionPlan)}})
	if err != nil {
		t.Fatal(err)
	}
	serve(t, h2, deletionRequest(other, organizationhttp.DeletionPlan, deletionPlanBody))
	if first == "" || q.planRequest.CascadeID == "" || q.planRequest.CascadeID == first {
		t.Fatal("the cascade ID does not depend on the deployment secret")
	}
}
