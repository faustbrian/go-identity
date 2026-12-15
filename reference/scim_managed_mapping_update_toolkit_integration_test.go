//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
)

// The native HTTPS journey calls this immediately before its first successful
// original-key update. The selected clean child originates that update, exact
// repeat and changed-intent conflict. The existing native call then recovers
// the child's original result, retaining all incumbent credential/User checks.
func proveReferenceSCIMManagedMappingUpdateToolkit(t *testing.T, ctx context.Context, f liveStores, client *http.Client, base, origin string, owner organizationTestHuman, predecessor scimhttp.ManagedConnectionView, mappings []scimhttp.ManagedMappingView, key string) {
	t.Helper()
	binary := os.Getenv("IDENTITYTEST_REFERENCE_SCIM_MANAGED_MAPPING_UPDATE_BINARY")
	if binary == "" {
		return
	}
	if !filepath.IsAbs(binary) || base != origin || client == nil || len(owner.cookies) != 1 || owner.cookies[0].Raw == "" ||
		owner.csrf == "" || owner.sessionID == "" || owner.user == "" || predecessor.ConnectionID == "" || predecessor.Version != 1 || key == "" ||
		len(predecessor.Mappings) != 1 || len(mappings) != 2 || reflect.DeepEqual(predecessor.Mappings, mappings) {
		t.Fatal("external mapping update requires the genuine original browser and selected predecessor/intent")
	}
	readNative := func(version uint64, selected []scimhttp.ManagedMappingView) string {
		t.Helper()
		var durableVersion, policy, command string
		var wire []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT c.version::text,m.mappings,m.deprovision_policy,c.command_id
 FROM scim.connections c JOIN scim.managed_connections m USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE c.tenant_id=$1 AND c.organization_id=$2 AND c.provider_id=$3 AND c.connection_id=$4 AND c.state='active'`,
			string(predecessor.TenantID), string(predecessor.OrganizationID), string(predecessor.ProviderID), string(predecessor.ConnectionID)).Scan(&durableVersion, &wire, &policy, &command); err != nil {
			t.Fatal("cannot observe selected native mapping update record")
		}
		defer clear(wire)
		var got []scimhttp.ManagedMappingView
		if durableVersion != strconv.FormatUint(version, 10) || policy != predecessor.DeprovisionPolicy || json.Unmarshal(wire, &got) != nil || !reflect.DeepEqual(got, selected) {
			t.Fatal("external mapping update lost exact durable selected mappings, version or policy")
		}
		if _, err := identity.ParseCommandID(command); err != nil {
			t.Fatal("selected native mapping update has no canonical durable command")
		}
		return command
	}
	readNative(predecessor.Version, predecessor.Mappings)
	var before int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.scim.connection-update' AND state='committed'`, string(predecessor.TenantID)).Scan(&before); err != nil || before != 0 {
		t.Fatal("external mapping consumer was not the first native successful update")
	}
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/session/get", nil)
	if err != nil {
		t.Fatal("cannot observe original browser before external mapping update")
	}
	request.AddCookie(owner.cookies[0])
	response, err := browser.Do(request)
	if err != nil || response == nil || response.Body == nil {
		t.Fatal("original mapping administrator observation did not return a genuine response")
	}
	defer response.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 8193))
	closeErr := response.Body.Close()
	defer clear(body)
	var observed struct {
		Authenticated bool                               `json:"authenticated"`
		Principal     *struct{ TenantID, UserID string } `json:"principal"`
		Session       *struct {
			ID string `json:"id"`
		} `json:"session"`
	}
	if readErr != nil || closeErr != nil || len(body) > 8192 || json.Unmarshal(body, &observed) != nil || !observed.Authenticated ||
		observed.Principal == nil || observed.Principal.TenantID != string(owner.auth.TenantID) || observed.Principal.UserID != string(owner.user) || observed.Session == nil || observed.Session.ID != owner.sessionID ||
		response.StatusCode != http.StatusOK || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 ||
		len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 {
		t.Fatal("external mapping fixture did not authenticate the exact original native session")
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: response.TLS.PeerCertificates[0].Raw})
	input := struct {
		Origin, Certificate, SigninSetCookie, CSRF string
		SessionID, TenantID, UserID                string
		OrganizationID, ProviderID, ConnectionID   string
		RequestKey                                 string
		ExpectedVersion                            uint64
		OriginalMappings, Mappings                 []scimhttp.ManagedMappingView
		DeprovisionPolicy                          string
	}{origin, string(certificate), owner.cookies[0].Raw, owner.csrf,
		owner.sessionID, string(owner.auth.TenantID), string(owner.user),
		string(predecessor.OrganizationID), string(predecessor.ProviderID), string(predecessor.ConnectionID), key,
		predecessor.Version, predecessor.Mappings, mappings, predecessor.DeprovisionPolicy}
	runExternalAdminConsumer(t, ctx, binary, input, "TestReferenceSCIMManagedMappingUpdateLoopback",
		"IDENTITYTEST_REFERENCE_SCIM_MANAGED_MAPPING_UPDATE_STDIN",
		"identitytest original-browser SCIM mapping update and repeat verified", "reference_scim_managed_mapping_update_test.go:")
	command := readNative(predecessor.Version+1, mappings)
	raw, err := base64.RawURLEncoding.DecodeString(command)
	if err != nil {
		t.Fatal("cannot read exact native mapping command identity")
	}
	var commands, audits, events, bindings int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.scim.connection-update' AND state='committed'),
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id JOIN identity.commands c USING(command_id) WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='identity.scim.connection-update' AND c.state='committed' AND a.outcome=$4),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN identity.commands c USING(command_id) WHERE c.tenant_id=$1 AND c.command_id=$2 AND c.purpose='identity.scim.connection-update' AND c.state='committed'),
 (SELECT count(*) FROM identity.request_key_mappings WHERE tenant_id=$1 AND command_id=$2 AND actor_id=$3 AND actor_kind='user' AND method='POST' AND route_id='identity.scim.connection-update')`,
		string(predecessor.TenantID), raw, string(owner.user), int64(audit.OutcomeSucceeded)).Scan(&commands, &audits, &events, &bindings); err != nil || commands != 1 || audits != 1 || events != 1 || bindings != 1 {
		t.Fatal("external original mapping update/repeat did not retain one attributed native command, success audit, event and key binding")
	}
}
