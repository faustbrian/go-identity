package impersonationhttp_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	impersonationhttp "github.com/faustbrian/go-identity/http/impersonation"
	"github.com/faustbrian/go-identity/impersonation"
	impersonationpg "github.com/faustbrian/go-identity/impersonation/postgres"
)

type directStopOwner struct{ *stopPort }

func (directStopOwner) AllowsDirectActivation() bool { return true }

type directQuorumOwner struct{ *quorumPort }

func (directQuorumOwner) AllowsDirectActivation() bool { return true }

func TestDirectStopSelectsExactActiveVersionAndRejectsPositiveOwner(t *testing.T) {
	p := &stopPort{t: t, outcome: identity.CommitOutcomeCommitted}
	c := stopConfig(p)
	if _, err := impersonationhttp.NewDirectStopFeature(c); err == nil {
		t.Fatal("direct Stop accepted an ordinary approved-grant owner")
	}
	c.Native = directStopOwner{p}
	feature, err := impersonationhttp.NewDirectStopFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	bad := httptest.NewRecorder()
	h.ServeHTTP(bad, stopRequest(`{}`, true))
	if bad.Code != http.StatusServiceUnavailable || len(bad.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("direct Stop cleared a child from the positive 3-to-4 result")
	}
	p.changeReceipt = func(result *identity.CommandResult) {
		result.Feature.BeforeVersion, result.Feature.AfterVersion = 1, 2
	}
	good := httptest.NewRecorder()
	h.ServeHTTP(good, stopRequest(`{}`, true))
	if good.Code != http.StatusOK || len(good.Header().Values("Set-Cookie")) != 2 || !strings.Contains(good.Body.String(), `"stopped":true`) {
		t.Fatal("direct Stop did not clear only its two child cookies", good.Code)
	}
}

func TestDirectQuorumRequiresZeroAndNoReviewer(t *testing.T) {
	p, rate := quorumFixture(t)
	c := quorumConfig(p, rate)
	if _, err := impersonationhttp.NewDirectQuorumReadFeature(c); err == nil {
		t.Fatal("direct Quorum accepted an ordinary approved-grant owner")
	}
	c.Native = directQuorumOwner{p}
	feature, err := impersonationhttp.NewDirectQuorumReadFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range []impersonation.Status{impersonation.StatusActive, impersonation.StatusStopped, impersonation.StatusRevoked, impersonation.StatusExpired} {
		p.result = impersonationpg.QuorumResult{GrantID: startGrantID, Status: status, Approvals: []impersonationpg.QuorumApproval{}}
		w := serveQuorum(t, h, quorumRequest())
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"requiredApprovals":0,"approvals":[]`) {
			t.Fatal("direct Quorum did not retain zero approvals and exact status", status, w.Code)
		}
	}
	for _, result := range []impersonationpg.QuorumResult{
		{GrantID: startGrantID, Status: impersonation.StatusPendingApproval, Approvals: []impersonationpg.QuorumApproval{}},
		{GrantID: startGrantID, Status: impersonation.StatusActive, RequiredApprovals: 1, Approvals: []impersonationpg.QuorumApproval{}},
		{GrantID: startGrantID, Status: impersonation.StatusActive, Approvals: nil},
		{GrantID: startGrantID, Status: impersonation.StatusActive, Approvals: []impersonationpg.QuorumApproval{{ApproverID: "unexpected-reviewer"}}},
	} {
		p.result = result
		w := serveQuorum(t, h, quorumRequest())
		if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), startGrantID) {
			t.Fatal("direct Quorum accepted a malformed or positive profile", w.Code)
		}
	}
}
