package organizationhttp_test

import (
	"context"
	"encoding/json"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	organization "github.com/faustbrian/go-organization"
	"net/http"
	"testing"
)

type activeMemberPort struct {
	calls int
	deny  bool
}

func (p *activeMemberPort) GetActiveMember(_ context.Context, r organization.ActiveOrganizationReadRequest) (organization.ActiveMemberView, error) {
	p.calls++
	if p.deny {
		return organization.ActiveMemberView{}, organization.ErrForbidden
	}
	return organization.ActiveMemberView{SessionID: "session-a", SessionVersion: 1}, nil
}

func TestActiveMemberHTTPExplicitNoneAndDenial(t *testing.T) {
	f := newFixture(t)
	p := &activeMemberPort{}
	f.c.Service, f.c.AdminRate, f.c.ActiveMember = nil, nil, p
	feature, err := organizationhttp.NewFeature(organizationhttp.FeatureConfig{Config: f.c, MemberActiveGet: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	call := func(path string) int {
		r := request(f, path, "", false)
		r.Method = http.MethodGet
		w := serve(t, h, r)
		if w.Code == http.StatusOK {
			var out organizationhttp.ActiveMemberResponse
			if json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Selected || out.Membership != nil {
				t.Fatal("unselected must be explicit none")
			}
		}
		return w.Code
	}
	if got := call("/v1/organization/member/active-get"); got != http.StatusOK {
		t.Fatalf("explicit none: HTTP %d", got)
	}
	if got := call("/v1/organization/member/active-get?userID=other"); got != http.StatusBadRequest || p.calls != 1 {
		t.Fatal("caller selector reached owner")
	}
	p.deny = true
	if got := call("/v1/organization/member/active-get"); got != http.StatusForbidden {
		t.Fatalf("policy denial: HTTP %d", got)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil || len(ops) != 1 || ops[0].Record.OperationID != string(organization.ActiveMemberGet) || ops[0].Route.RatePolicy != "rate.safe" || ops[0].Wire == nil {
		t.Fatal("missing independently selected safe operation", err)
	}
}
