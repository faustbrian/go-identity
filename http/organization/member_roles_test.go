package organizationhttp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	organization "github.com/faustbrian/go-organization"
)

type memberRolesPort struct {
	*updatePort
	sets         organization.MemberRolesUpdateOperationRequest
	staticSchema bool
	history      []organization.MemberRolesUpdateOperationRequest
}

func (p *memberRolesPort) UpdateMemberRoles(ctx context.Context, r organization.MemberRolesUpdateOperationRequest, network string) (organization.StoreResult, error) {
	p.sets, p.network = r, network
	p.history = append(p.history, r)
	out, err := p.mutation(ctx, organization.UpdateMember, r.Authentication, r.OrganizationID, r.UserID)
	if out.Receipt.Feature != nil {
		if !p.staticSchema {
			d := organization.UpdateMember.Descriptor()
			d.SchemaID = organization.MemberRolesCommandSchema
			out.Receipt.Feature.Operation = d
			out.Receipt.Binding.SchemaID = d.SchemaID
		}
		if out.Receipt.Outcome == identity.CommitOutcomeCommitted {
			out.Receipt.Feature.BeforeVersion, out.Receipt.Feature.AfterVersion = r.OrganizationVersion, r.OrganizationVersion+1
		}
	}
	return out, err
}

func memberRolesHandler(t *testing.T, f *fixture, p *memberRolesPort, selected bool) http.Handler {
	t.Helper()
	f.c.Service = nil
	f.c.MemberUpdater = p
	if selected {
		f.c.MemberRoles = p
	}
	feature, err := organizationhttp.NewFeature(organizationhttp.FeatureConfig{Config: f.c, MemberUpdate: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

const memberUpdateBase = `"organizationID":"organization-a","organizationVersion":7,"userID":"user-b","memberVersion":2,"role":"member"`

func TestMemberUpdateRoutesRoleAndTeamSetsToTheirOwner(t *testing.T) {
	f := newFixture(t)
	p := &memberRolesPort{updatePort: &updatePort{nativePort: f.port}}
	h := memberRolesHandler(t, f, p, true)
	w := serve(t, h, request(f, "/v1/organization/member/update", `{`+memberUpdateBase+`,"dynamicRoleIDs":["writer","reader"],"teamIDs":["support"]}`, true))
	var out organizationhttp.MutationResponse
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Committed || out.AfterVersion != 8 || out.Recovery == nil || out.Recovery.SchemaID != organization.MemberRolesCommandSchema {
		t.Fatal("role and team set update", w.Code, w.Body.String())
	}
	if !reflect.DeepEqual(p.sets.DynamicRoleIDs, []organization.ID{"reader", "writer"}) || !p.sets.ReplaceTeams || !reflect.DeepEqual(p.sets.TeamIDs, []organization.ID{"support"}) || p.sets.UserID != "user-b" || p.sets.Role != organization.RoleMember || p.member.UserID != "" {
		t.Fatal("sets not forwarded exactly to the role-set owner", p.sets.DynamicRoleIDs, p.sets.TeamIDs)
	}
	w = serve(t, h, request(f, "/v1/organization/member/update", `{`+memberUpdateBase+`,"dynamicRoleIDs":[]}`, true))
	if w.Code != 200 || p.sets.ReplaceTeams || len(p.sets.DynamicRoleIDs) != 0 || p.sets.DynamicRoleIDs == nil {
		t.Fatal("empty role set without teams", w.Code)
	}
	// Without sets the static-only owner keeps serving the route.
	w = serve(t, h, request(f, "/v1/organization/member/update", `{"organizationID":"organization-a","organizationVersion":7,"userID":"user-b","memberVersion":2,"role":"administrator"}`, true))
	if w.Code != 200 || p.member.Role != organization.RoleAdministrator {
		t.Fatal("static-only update", w.Code)
	}
}

func TestMemberUpdateRejectsMalformedOrUnselectedSets(t *testing.T) {
	tooManyRoles := make([]string, organization.MaximumMemberDynamicRoles+1)
	for i := range tooManyRoles {
		tooManyRoles[i] = fmt.Sprintf("%q", fmt.Sprintf("role-%02d", i))
	}
	tooManyTeams := make([]string, organization.MaximumMemberTeams+1)
	for i := range tooManyTeams {
		tooManyTeams[i] = fmt.Sprintf("%q", fmt.Sprintf("team-%02d", i))
	}
	for _, tc := range []struct {
		name, extra string
		selected    bool
	}{
		{"unselected", `"dynamicRoleIDs":["reader"]`, false},
		{"teams-without-roles", `"teamIDs":["support"]`, true},
		{"null-roles", `"dynamicRoleIDs":null`, true},
		{"null-teams", `"dynamicRoleIDs":["reader"],"teamIDs":null`, true},
		{"duplicate-role", `"dynamicRoleIDs":["reader","reader"]`, true},
		{"static-role-name", `"dynamicRoleIDs":["owner"]`, true},
		{"duplicate-team", `"dynamicRoleIDs":[],"teamIDs":["support","support"]`, true},
		{"non-string", `"dynamicRoleIDs":[1]`, true},
		{"too-many-roles", `"dynamicRoleIDs":[` + strings.Join(tooManyRoles, ",") + `]`, true},
		{"too-many-teams", `"dynamicRoleIDs":[],"teamIDs":[` + strings.Join(tooManyTeams, ",") + `]`, true},
	} {
		f := newFixture(t)
		p := &memberRolesPort{updatePort: &updatePort{nativePort: f.port}}
		w := serve(t, memberRolesHandler(t, f, p, tc.selected), request(f, "/v1/organization/member/update", `{`+memberUpdateBase+`,`+tc.extra+`}`, true))
		if w.Code != 400 || p.calls != 0 || f.rate.calls != 0 || f.reads.Load() != 0 {
			t.Fatal("malformed role or team set reached the owner", tc.name, w.Code)
		}
	}
}

func TestMemberUpdateRoleSetRequiresItsOwnReceiptSchema(t *testing.T) {
	f := newFixture(t)
	p := &memberRolesPort{updatePort: &updatePort{nativePort: f.port}, staticSchema: true}
	w := serve(t, memberRolesHandler(t, f, p, true), request(f, "/v1/organization/member/update", `{`+memberUpdateBase+`,"dynamicRoleIDs":["reader"]}`, true))
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), `"committed":true`) || p.calls != 1 {
		t.Fatal("static-schema receipt accepted for a role-set update", w.Code)
	}
}

// staticRolesSchemaPort answers a static-only update with a role-set receipt.
type staticRolesSchemaPort struct{ *memberRolesPort }

func (p staticRolesSchemaPort) UpdateMember(ctx context.Context, r organization.UpdateMemberOperationRequest, network string) (organization.StoreResult, error) {
	out, err := p.updatePort.UpdateMember(ctx, r, network)
	if out.Receipt.Feature != nil {
		d := organization.UpdateMember.Descriptor()
		d.SchemaID = organization.MemberRolesCommandSchema
		out.Receipt.Feature.Operation = d
		out.Receipt.Binding.SchemaID = d.SchemaID
	}
	return out, err
}

func TestMemberUpdateStaticBodyRefusesRoleSetReceipt(t *testing.T) {
	f := newFixture(t)
	p := &memberRolesPort{updatePort: &updatePort{nativePort: f.port}}
	f.c.Service = nil
	f.c.MemberUpdater, f.c.MemberRoles = staticRolesSchemaPort{p}, p
	feature, err := organizationhttp.NewFeature(organizationhttp.FeatureConfig{Config: f.c, MemberUpdate: true})
	if err != nil {
		t.Fatal(err)
	}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	w := serve(t, h, request(f, "/v1/organization/member/update", `{"organizationID":"organization-a","organizationVersion":7,"userID":"user-b","memberVersion":2,"role":"administrator"}`, true))
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), `"committed":true`) || p.calls != 1 {
		t.Fatal("role-set receipt accepted for a static-only update", w.Code)
	}
}

func TestMemberUpdateSetsAreUnorderedAndTeamsNeedNoRoles(t *testing.T) {
	f := newFixture(t)
	p := &memberRolesPort{updatePort: &updatePort{nativePort: f.port}}
	h := memberRolesHandler(t, f, p, true)
	for _, order := range []string{`["writer","reader"],"teamIDs":["support","engineering"]`, `["reader","writer"],"teamIDs":["engineering","support"]`} {
		if w := serve(t, h, request(f, "/v1/organization/member/update", `{`+memberUpdateBase+`,"dynamicRoleIDs":`+order+`}`, true)); w.Code != 200 {
			t.Fatal("reordered set update", w.Code)
		}
	}
	if len(p.history) != 2 || !reflect.DeepEqual(p.history[0].DynamicRoleIDs, p.history[1].DynamicRoleIDs) || !reflect.DeepEqual(p.history[0].TeamIDs, p.history[1].TeamIDs) || !reflect.DeepEqual(p.history[0].TeamIDs, []organization.ID{"engineering", "support"}) {
		t.Fatal("reordered sets changed the forwarded intent", p.history)
	}
	first, _ := p.history[0].IdempotencyKey.Digest([32]byte{1})
	second, _ := p.history[1].IdempotencyKey.Digest([32]byte{1})
	if first != second {
		t.Fatal("same Idempotency-Key not forwarded unchanged")
	}
	w := serve(t, h, request(f, "/v1/organization/member/update", `{`+memberUpdateBase+`,"dynamicRoleIDs":[],"teamIDs":["support"]}`, true))
	if w.Code != 200 || len(p.sets.DynamicRoleIDs) != 0 || !p.sets.ReplaceTeams || !reflect.DeepEqual(p.sets.TeamIDs, []organization.ID{"support"}) {
		t.Fatal("empty role set with a team set", w.Code)
	}
}

func TestMemberUpdateWireAdvertisesSetsOnlyWhenSelected(t *testing.T) {
	for _, selected := range []bool{true, false} {
		f := newFixture(t)
		p := &memberRolesPort{updatePort: &updatePort{nativePort: f.port}}
		f.c.Service, f.c.MemberUpdater = nil, p
		if selected {
			f.c.MemberRoles = p
		}
		feature, err := organizationhttp.NewFeature(organizationhttp.FeatureConfig{Config: f.c, MemberUpdate: true})
		if err != nil {
			t.Fatal(err)
		}
		wire := string(feature.Operations()[0].Wire.Definition)
		if strings.Contains(wire, `"dynamicRoleIDs"`) != selected || strings.Contains(wire, `"teamIDs"`) != selected {
			t.Fatal("member update wire sets", selected)
		}
	}
}
