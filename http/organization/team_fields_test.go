package organizationhttp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	organization "github.com/faustbrian/go-organization"
)

type teamFieldsPort struct {
	raw    *teamCRUDPort
	create organization.TeamFieldsCreateOperationRequest
	update organization.TeamFieldsUpdateOperationRequest
	calls  int
	change func(*organization.StoreResult)
}

func TestTeamFieldsSelectedBoundsConfigurationAndOutcome(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		count, want int
	}{
		{"maximum-count", "9223372036854775807", 16, 200},
		{"excess-count", "0", 17, 400},
		{"maximum-string", strings.Repeat("a", 4096), 1, 200},
		{"excess-string", strings.Repeat("a", 4097), 1, 400},
		{"complete-envelope", strings.Repeat("a", 4096), 2, 400},
		{"nul", "a\x00b", 1, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, p, c := selectedTeamFields(t, true)
			c.Config.Network.Limits.MaximumFields, c.Config.Network.Limits.MaximumBodyBytes, c.Config.Network.Limits.MaximumDecodedBytes = 128, 65536, 65536
			fields := []map[string]any{}
			for i := 0; i < tc.count; i++ {
				kind := "string"
				if strings.Contains(tc.name, "count") {
					kind = "int64"
				}
				fields = append(fields, map[string]any{"name": fmt.Sprintf("field%d", i), "kind": kind, "value": tc.value})
			}
			body, err := json.Marshal(map[string]any{"organizationID": "organization-a", "teamID": "team-a", "organizationVersion": 7, "name": "Engineering", "schemaVersion": 3, "fields": fields})
			if err != nil {
				t.Fatal(err)
			}
			w := serve(t, teamFieldsHandler(t, c), teamCRUDRequest(f, organization.CreateTeam, string(body)))
			if w.Code != tc.want || tc.want == 200 && len(p.create.Fields) != tc.count || tc.want != 200 && p.calls != 0 {
				t.Fatal("typed scalar/envelope bound changed", w.Code, w.Body.String())
			}
		})
	}
	for _, change := range []func(*organizationhttp.TeamFieldsConfig){
		func(c *organizationhttp.TeamFieldsConfig) { c.Service = nil },
		func(c *organizationhttp.TeamFieldsConfig) { c.Service = (*teamFieldsPort)(nil) },
		func(c *organizationhttp.TeamFieldsConfig) { c.Profile.Fingerprint = [32]byte{} },
		func(c *organizationhttp.TeamFieldsConfig) { c.Profile.SchemaVersion = 0 },
	} {
		f, _, c := selectedTeamFields(t, true)
		change(c.Config.TeamFields)
		if _, err := organizationhttp.NewFeature(c); err == nil || f.reads.Load() != 0 {
			t.Fatal("incomplete typed selection exposed feature", err)
		}
	}
	t.Run("immutable-selection", func(t *testing.T) {
		f, p, c := selectedTeamFields(t, true)
		h := teamFieldsHandler(t, c)
		c.Config.TeamFields.Profile.SchemaVersion = 9
		c.Config.TeamFields.Service = nil
		w := serve(t, h, teamCRUDRequest(f, organization.CreateTeam, teamFieldsCreateBody))
		if w.Code != 200 || p.create.SchemaVersion != 3 {
			t.Fatal("mutable deployment pointer changed frozen selection", w.Code)
		}
	})
	for _, tc := range []struct {
		name     string
		err      error
		outcome  identity.CommitOutcome
		status   int
		recovery bool
	}{
		{"forbidden", organization.ErrForbidden, identity.CommitOutcomeInvalid, 403, false},
		{"conflict", organization.ErrConflict, identity.CommitOutcomeInvalid, 409, false},
		{"unknown", organization.ErrUnavailable, identity.CommitOutcomeUnknown, 503, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, p, c := selectedTeamFields(t, true)
			p.raw.native.err, p.raw.native.outcome = tc.err, tc.outcome
			if !tc.recovery {
				p.change = func(out *organization.StoreResult) { out.Receipt = identity.CommandResult{} }
			}
			w := serve(t, teamFieldsHandler(t, c), teamCRUDRequest(f, organization.UpdateTeam, teamFieldsUpdateBody))
			var out organizationhttp.MutationResponse
			if w.Code != tc.status || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Committed || (out.Recovery != nil) != tc.recovery || tc.recovery && out.Recovery.SchemaID != "organization-team-fields" {
				t.Fatal("selected native denial/original outcome changed", w.Code, w.Body.String())
			}
		})
	}
	t.Run("wrong-native-schema", func(t *testing.T) {
		f, p, c := selectedTeamFields(t, true)
		p.change = func(out *organization.StoreResult) {
			out.Receipt.Binding.SchemaID = organization.CreateTeam.Descriptor().SchemaID
			out.Receipt.Feature.Operation = organization.CreateTeam.Descriptor()
		}
		w := serve(t, teamFieldsHandler(t, c), teamCRUDRequest(f, organization.CreateTeam, teamFieldsCreateBody))
		if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "\"recovery\"") {
			t.Fatal("raw native receipt reinterpreted as typed result", w.Code, w.Body.String())
		}
	})
}

func FuzzTeamFieldsClosedScalarInput(f *testing.F) {
	for _, body := range []string{teamFieldsCreateBody, teamCreateBody, `{"schemaVersion":3,"fields":null}`, `{"schemaVersion":3,"fields":[{"name":"field","kind":"int64","value":"-0"}]}`} {
		f.Add(body)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 65536 {
			return
		}
		fixture, p, c := selectedTeamFields(t, true)
		w := serve(t, teamFieldsHandler(t, c), teamCRUDRequest(fixture, organization.CreateTeam, body))
		if w.Code == 200 {
			if p.calls == 1 {
				if p.create.Validate() != nil || p.create.SchemaVersion != 3 {
					t.Fatal("malformed typed input acquired native success")
				}
			} else if p.raw.create.Validate() != nil {
				t.Fatal("malformed raw input acquired native success")
			}
		} else if p.calls != 0 || fixture.port.calls != 0 {
			t.Fatal("rejected input reached native mutation")
		}
	})
}

func (p *teamFieldsPort) mutation(ctx context.Context, op organization.Operation, auth organization.Authentication, org organization.ID, version uint64) (organization.StoreResult, error) {
	p.calls++
	out, err := p.raw.mutate(ctx, op, auth, org, "user-a", version)
	out.Receipt.Binding.SchemaID = "organization-team-fields"
	out.Receipt.Feature.Operation.SchemaID = "organization-team-fields"
	if p.change != nil {
		p.change(&out)
	}
	return out, err
}
func (p *teamFieldsPort) CreateTeamFields(ctx context.Context, r organization.TeamFieldsCreateOperationRequest, network string) (organization.StoreResult, error) {
	p.create, p.raw.native.network = r, network
	return p.mutation(ctx, organization.CreateTeam, r.Authentication, r.OrganizationID, r.OrganizationVersion)
}
func (p *teamFieldsPort) UpdateTeamFields(ctx context.Context, r organization.TeamFieldsUpdateOperationRequest, network string) (organization.StoreResult, error) {
	p.update, p.raw.native.network = r, network
	return p.mutation(ctx, organization.UpdateTeam, r.Authentication, r.OrganizationID, r.OrganizationVersion)
}

func selectedTeamFields(t testing.TB, selected bool) (*fixture, *teamFieldsPort, organizationhttp.FeatureConfig) {
	t.Helper()
	f := newFixture(t)
	raw := &teamCRUDPort{teamMembershipPort: &teamMembershipPort{native: f.port}}
	p := &teamFieldsPort{raw: raw}
	f.c.TeamCreator, f.c.TeamUpdater, f.c.TeamLister, f.c.TeamDeleter = raw, raw, raw, raw
	if selected {
		f.c.TeamFields = &organizationhttp.TeamFieldsConfig{Service: p, Profile: organization.TeamFieldsProfile{SchemaID: "ordinary-team", SchemaVersion: 3, Fingerprint: [32]byte{1}}}
	}
	return f, p, organizationhttp.FeatureConfig{Config: f.c, TeamCreate: true, TeamUpdate: true, TeamDelete: true, TeamList: true}
}
func teamFieldsHandler(t testing.TB, c organizationhttp.FeatureConfig) http.Handler {
	t.Helper()
	feature, err := organizationhttp.NewFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

const teamFieldsCreateBody = `{"organizationID":"organization-a","teamID":"team-a","organizationVersion":7,"name":"Engineering","schemaVersion":3,"fields":[{"name":"counter","kind":"int64","value":"0"},{"name":"enabled","kind":"bool","value":false}]}`
const teamFieldsUpdateBody = `{"organizationID":"organization-a","teamID":"team-a","organizationVersion":7,"teamVersion":5,"name":"Engineering","schemaVersion":3,"fields":[{"name":"label","kind":"string","value":"Platform"}]}`

func TestTeamFieldsSelectedOriginalKeyAndRawCompatibility(t *testing.T) {
	f, p, c := selectedTeamFields(t, true)
	h := teamFieldsHandler(t, c)
	w := serve(t, h, teamCRUDRequest(f, organization.CreateTeam, teamFieldsCreateBody))
	var out organizationhttp.MutationResponse
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Committed || out.MemberID != "" || out.Recovery == nil || out.Recovery.SchemaID != "organization-team-fields" || p.create.Validate() != nil || p.create.SchemaVersion != 3 || len(p.create.Fields) != 2 || p.create.Fields[0].Value.Scalar.Int64 != 0 || p.create.Fields[1].Value.Scalar.Bool || p.raw.native.network != "198.51.100.7" {
		t.Fatal("typed original-key create lost intent or receipt", w.Code, w.Body.String())
	}
	key, _ := identity.NewIdempotencyKey([]byte("original-key"))
	want, _ := key.Digest([32]byte{4})
	got, err := p.create.IdempotencyKey.Digest([32]byte{4})
	if err != nil || got != want {
		t.Fatal("original initiating key changed", err)
	}
	w = serve(t, h, teamCRUDRequest(f, organization.UpdateTeam, teamFieldsUpdateBody))
	if w.Code != 200 || p.update.Validate() != nil || p.update.OrganizationVersion != 7 || p.update.TeamVersion != 5 || p.update.Name != "Engineering" || p.update.Fields[0].Value.Scalar.String != "Platform" || p.calls != 2 {
		t.Fatal("field-only exact-team update lost intent", w.Code, w.Body.String())
	}
	w = serve(t, h, teamCRUDRequest(f, organization.CreateTeam, teamCreateBody))
	if w.Code != 200 || p.calls != 2 || p.raw.create.Validate() != nil {
		t.Fatal("raw create changed", w.Code, w.Body.String())
	}
	w = serve(t, h, teamCRUDRequest(f, organization.UpdateTeam, teamUpdateBody))
	if w.Code != 200 || p.calls != 2 || p.raw.update.Validate() != nil {
		t.Fatal("raw update changed", w.Code, w.Body.String())
	}
	w = serve(t, h, teamCRUDRequest(f, organization.ListTeams, ""))
	if w.Code != 200 || p.calls != 2 || strings.Contains(w.Body.String(), "\"fields\"") || !strings.Contains(w.Body.String(), "\"teams\"") {
		t.Fatal("raw team list changed or acquired field reads", w.Code, w.Body.String())
	}
}

func TestTeamFieldsStrictSelectionAndClosedScalarInput(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		selected   bool
		op         organization.Operation
	}{
		{"unselected", teamFieldsCreateBody, false, organization.CreateTeam},
		{"missing-version", strings.Replace(teamFieldsCreateBody, `"schemaVersion":3,`, "", 1), true, organization.CreateTeam},
		{"wrong-version", strings.Replace(teamFieldsCreateBody, `"schemaVersion":3`, `"schemaVersion":2`, 1), true, organization.CreateTeam},
		{"null", strings.Replace(teamFieldsCreateBody, `[{"name":"counter","kind":"int64","value":"0"},{"name":"enabled","kind":"bool","value":false}]`, "null", 1), true, organization.CreateTeam},
		{"numeric-int", strings.Replace(teamFieldsCreateBody, `"value":"0"`, `"value":0`, 1), true, organization.CreateTeam},
		{"decimal-alias", strings.Replace(teamFieldsCreateBody, `"value":"0"`, `"value":"-0"`, 1), true, organization.CreateTeam},
		{"overflow", strings.Replace(teamFieldsCreateBody, `"value":"0"`, `"value":"9223372036854775808"`, 1), true, organization.CreateTeam},
		{"object", strings.Replace(teamFieldsUpdateBody, `"value":"Platform"`, `"value":{"nested":"unsupported"}`, 1), true, organization.UpdateTeam},
		{"extra-arm", strings.Replace(teamFieldsUpdateBody, `"kind":"string"`, `"kind":"string","bool":true`, 1), true, organization.UpdateTeam},
		{"unsupported-kind", strings.Replace(teamFieldsUpdateBody, `"kind":"string"`, `"kind":"time"`, 1), true, organization.UpdateTeam},
		{"extra-authority", strings.Replace(teamFieldsCreateBody, `"fields":`, `"schemaID":"caller","fields":`, 1), true, organization.CreateTeam},
		{"delete", strings.TrimSuffix(teamDeleteBody, "}") + `,"schemaVersion":3,"fields":[]}`, true, organization.DeleteTeam},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, p, c := selectedTeamFields(t, tc.selected)
			w := serve(t, teamFieldsHandler(t, c), teamCRUDRequest(f, tc.op, tc.body))
			if w.Code != 400 || p.calls != 0 || f.port.calls != 0 || f.reads.Load() != 0 {
				t.Fatal("unsupported metadata reached current auth/native owner", w.Code, w.Body.String())
			}
		})
	}
}

func TestTeamFieldsWireDescribesSelectedAndRawMutations(t *testing.T) {
	f, _, c := selectedTeamFields(t, true)
	feature, err := organizationhttp.NewFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Team fields", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		op   organization.Operation
		body string
	}{{organization.CreateTeam, teamFieldsCreateBody}, {organization.UpdateTeam, teamFieldsUpdateBody}, {organization.CreateTeam, teamCreateBody}, {organization.UpdateTeam, teamUpdateBody}} {
		r := teamCRUDRequest(f, tc.op, tc.body)
		w := serve(t, h, r)
		if w.Code != 200 || !requestConforms(t, doc.JSON(), r.URL.Path, tc.body) {
			t.Fatal("typed/raw wire mismatch", w.Code, w.Body.String())
		}
		assertWireResponse(t, doc.JSON(), r, w)
	}
}
