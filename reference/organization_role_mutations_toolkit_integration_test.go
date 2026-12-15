//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
)

const referenceOrganizationRoleMutationsToolkitBinaryEnv = "IDENTITYTEST_REFERENCE_ORGANIZATION_ROLE_MUTATIONS_BINARY"

func TestReferencePostgresOrganizationRoleMutationsToolkit(t *testing.T) {
	if os.Getenv(referenceOrganizationRoleMutationsToolkitBinaryEnv) == "" {
		t.Skip("no isolated published role mutation toolkit selected")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, organizationRoles: true, postgresBaseline: true})
}

type referenceOrganizationRoleMutationsToolkit struct {
	binary   string
	called   map[string]bool
	commands map[string]identity.CommandID
}

func newReferenceOrganizationRoleMutationsToolkit(t *testing.T) *referenceOrganizationRoleMutationsToolkit {
	t.Helper()
	binary := os.Getenv(referenceOrganizationRoleMutationsToolkitBinaryEnv)
	if binary == "" {
		return nil
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("published role mutation consumer requires an absolute test binary path")
	}
	return &referenceOrganizationRoleMutationsToolkit{binary: binary, called: make(map[string]bool), commands: make(map[string]identity.CommandID)}
}

func selectedReferenceRoleMutation(operation, key string) bool {
	return operation == "create" && key == "roles-create" || operation == "update" && key == "roles-update" || operation == "delete" && key == ""
}

// prove runs before the existing journey dispatches its original mutation.
// Its native read must observe the child's effect first; the incumbent HTTP
// dispatch and subsequent reconstruction therefore recover, not create, the
// original command. Other actors and failure-injection requests stay incumbent.
func (w *referenceOrganizationRoleMutationsToolkit) prove(t *testing.T, ctx context.Context, native *reference.OrganizationService, owner organizationTestHuman, base string, certificate []byte, operation, key string, body any) {
	t.Helper()
	if w == nil || !selectedReferenceRoleMutation(operation, key) || w.called[operation] {
		return
	}
	if len(certificate) == 0 || !referenceAdminInventoryLoopbackOrigin(base) || native == nil || owner.user == "" || owner.auth.Bearer.Token() == "" {
		t.Fatal("published role mutation consumer requires the genuine original bearer and verified listener")
	}
	wire, err := json.Marshal(body)
	defer clear(wire)
	var intent struct {
		OrganizationID      organization.ID                      `json:"organizationID"`
		RoleID              organization.ID                      `json:"roleID"`
		OrganizationVersion uint64                               `json:"organizationVersion"`
		RoleVersion         uint64                               `json:"roleVersion"`
		Name                string                               `json:"name"`
		Statements          []organizationhttp.RoleStatementView `json:"statements"`
	}
	if err != nil || len(wire) > 16384 || json.Unmarshal(wire, &intent) != nil || intent.OrganizationID == "" || intent.RoleID == "" {
		t.Fatal("published role mutation consumer requires the exact existing native intent")
	}
	input := struct {
		Origin, Certificate, Bearer, UserID, TenantID, Operation, RequestKey string
		Intent                                                               json.RawMessage
	}{base, string(certificate), owner.auth.Bearer.Token(), string(owner.user), string(owner.auth.TenantID), operation, key, wire}
	runExternalAdminConsumer(t, ctx, w.binary, input, "TestReferenceOrganizationRoleMutationsLoopback",
		"IDENTITYTEST_REFERENCE_ORGANIZATION_ROLE_MUTATIONS_STDIN", "identitytest original-bearer role mutation verified", "reference_organization_role_mutations_test.go:")
	request := organization.DynamicRoleReadRequest{Authentication: owner.auth, OrganizationID: intent.OrganizationID, RoleID: intent.RoleID, CorrelationID: "external-role-mutation-state"}
	current, err := native.GetDynamicRole(ctx, request)
	if operation == "delete" {
		// The child has already validated two identical committed receipts.
		// Native retired-role denial is additional state proof, not success
		// inferred from absence. The incumbent recovers the durable receipt next.
		if !errors.Is(err, organization.ErrForbidden) {
			t.Fatal("external role deletion did not establish the native terminal read fence")
		}
	} else {
		statements := make([]organization.RoleStatement, len(intent.Statements))
		for i, statement := range intent.Statements {
			effect := authorization.Allow
			if statement.Effect == "deny" {
				effect = authorization.Deny
			}
			statements[i] = organization.RoleStatement{PermissionID: statement.PermissionID, ResourceID: statement.ResourceID, Effect: effect}
		}
		if err != nil || current.Organization.ID != intent.OrganizationID || current.Organization.Version != intent.OrganizationVersion+1 || current.DynamicRole.ID != intent.RoleID || current.DynamicRole.Version != intent.RoleVersion+1 || current.DynamicRole.Name != intent.Name || !reflect.DeepEqual(current.DynamicRole.Statements, statements) {
			t.Fatal("external role mutation did not persist its exact ordered native role before incumbent recovery")
		}
	}
	w.called[operation] = true
}

// observe correlates the incumbent's original recovery receipt with exactly
// one native effect, successful audit and outbox binding after the child's
// explicit retry. The query is bounded to that exact canonical command ID.
func (w *referenceOrganizationRoleMutationsToolkit) observe(t *testing.T, ctx context.Context, f liveStores, operation, key string, result organizationhttp.MutationResponse) {
	t.Helper()
	if w == nil || !selectedReferenceRoleMutation(operation, key) || !w.called[operation] || !result.Committed {
		return
	}
	if _, err := identity.ParseCommandID(string(result.CommandID)); err != nil || !result.Committed || result.Recovery == nil || result.Recovery.CommandID != result.CommandID || result.Recovery.OperationID != "identity.organization.role."+operation {
		t.Fatal("incumbent recovery did not retain the child's original native role receipt")
	}
	if original := w.commands[operation]; original != "" && original != result.CommandID {
		t.Fatal("incumbent role retry changed the original native command")
	}
	// The native organization effect journal retains the printable command,
	// while audit/outbox kernel bindings use its original 16-byte identity.
	rawID, err := base64.RawURLEncoding.Strict().DecodeString(string(result.CommandID))
	if err != nil || len(rawID) != 16 {
		t.Fatal("incumbent role receipt did not retain the native binary command identity")
	}
	defer clear(rawID)
	var effects, audits, events int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM organization.command_effects WHERE command_id=$1),
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id WHERE b.command_id=$2 AND a.outcome=$3),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$2)`, string(result.CommandID), rawID, int64(audit.OutcomeSucceeded)).Scan(&effects, &audits, &events); err != nil || effects != 1 || audits != 1 || events != 1 {
		t.Fatal("external role mutation and retry did not retain singleton native effect, audit and event custody")
	}
	w.commands[operation] = result.CommandID
}

func (w *referenceOrganizationRoleMutationsToolkit) finish(t *testing.T) {
	t.Helper()
	if w == nil {
		return
	}
	if len(w.called) != 3 || len(w.commands) != 3 || w.commands["create"] == w.commands["update"] || w.commands["create"] == w.commands["delete"] || w.commands["update"] == w.commands["delete"] {
		t.Fatal("genuine role journey did not verify all three published mutation helpers and distinct native commands")
	}
	t.Log("external published role helpers committed exact original intent and retained singleton native effects")
}
