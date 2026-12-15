//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	apikeyhttp "github.com/faustbrian/go-identity/http/apikey"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresAPIKeyVerifyHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		apiKey: true, apiKeyUpgrade: true, apiKeyVerifyHTTPS: true, postgresBaseline: true,
	})
}

// The existing signup hook supplies the registered account and ordinary native
// owners. Only the supported bearer management graph is added to issue a key;
// both HTTPS variants use Reference's actual independently selected endpoint.
func proveReferenceAPIKeyVerifyHTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, serverConfig reference.ReferenceConfig, origin string, user identity.UserID) {
	t.Helper()
	configureReferenceAPIKey(t, &c, origin)
	spec := c.APIKey.Configuration.Spec()
	if spec.Algorithm != apikey.AlgorithmModernHMACSHA256 || spec.PermissionReduction != apikey.PermissionReductionNarrow || spec.Quota != apikey.QuotaUnlimited || spec.Cache != apikey.CacheDisabled || c.APIKey.Valkey != nil || c.APIKey.OrganizationValkey != nil {
		t.Fatal("HTTPS verification requires the genuine modern unlimited Narrow uncached profile")
	}
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin, c.HTTPAPIKey = &signin, nil, nil
	c.HTTPAPIKeyVerify = false
	stores, features := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	request := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/postgres", "identity/risk/postgres", "identity/otp/postgres", "identity/session/postgres", "identity/delivery/postgres", "authorization/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity", "rate-limit/postgres", "identity/password/postgres", "identity/mfa/postgres", "capability/postgres/identity", "identity/apikey/postgres"})
	request.CommandID = "migration_apikey_verify_https_0001"
	var err error
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("apply-api-key-verify-https"))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := stores.ReferenceMigrationApply(ctx, request); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("HTTPS verification native API-key migration", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("HTTPS verification native owner initialization", err)
	}
	owner, err := features.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	caller := referenceAPIKeyBearer(t, ctx, features, c, origin, user)
	key, err := identity.NewIdempotencyKey([]byte("reference-https-verification-key"))
	if err != nil {
		t.Fatal(err)
	}
	issued, err := owner.Create(ctx, apikey.CreateRequest{Authentication: caller, IdempotencyKey: key, Name: "Reference HTTPS verification", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1"})
	if err != nil {
		t.Fatal("genuine Reference verification key issuance", err)
	}
	record, ok := issued.Record()
	if !ok || record.Owner.Spec().Kind != apikey.OwnerUser || record.Owner.Spec().UserID != user || record.ConfigurationID != spec.ID || record.ConfigurationRevision != spec.Revision || record.Status != apikey.KeyActive {
		t.Fatal("HTTPS verification lost the genuinely registered credential owner")
	}
	wire, err := issued.Reveal()
	if err != nil {
		t.Fatal("original modern verification key unavailable")
	}
	type effects struct{ sessions, issuances, keyCommands int }
	observe := func() effects {
		t.Helper()
		var out effects
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM session_store.sessions WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM session_store.session_issuances WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM identity_api_keys.command_effects WHERE tenant_id=$1)`, otpTenant, string(user)).Scan(&out.sessions, &out.issuances, &out.keyCommands); err != nil {
			t.Fatal("HTTPS verification native effect observation", err)
		}
		return out
	}
	newHTTPS := func(selected reference.FeatureSet) *httptest.Server {
		t.Helper()
		server, err := reference.NewServer(serverConfig, deps, selected)
		if err != nil {
			t.Fatal("Reference API-key verification HTTPS composition", err)
		}
		network := httptest.NewTLSServer(server.Handler())
		t.Cleanup(network.Close)
		network.Client().Timeout = 5 * time.Second
		return network
	}
	call := func(network *httptest.Server, bearer string) (*http.Response, []byte) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, network.URL+"/v1/apikey/verify", bytes.NewBufferString(`{"requiredPermissions":["invoice.read"]}`))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		r.GetBody = nil
		response, err := network.Client().Do(r)
		if err != nil {
			t.Fatal("Reference API-key verification HTTPS request", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > 16384 || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || len(response.Cookies()) != 0 || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("Authorization") != "" || bytes.Contains(body, []byte(wire)) || bytes.Contains(body, []byte(caller.Bearer.Token())) {
			t.Fatal("verification HTTPS response violated TLS, bounds, cleanup or credential custody")
		}
		return response, body
	}
	unselected := newHTTPS(features)
	before := observe()
	for _, bearer := range []string{"", wire} {
		response, _ := call(unselected, bearer)
		if response.StatusCode != http.StatusNotFound || observe() != before {
			t.Fatal("unselected verification route authenticated or changed native state", response.StatusCode)
		}
	}
	c.HTTPAPIKeyVerify = true
	_, selected := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	if err := selected.Initialize(ctx); err != nil {
		t.Fatal("selected API-key verification graph initialization", err)
	}
	network := newHTTPS(selected)
	response, body := call(network, wire)
	var accepted apikeyhttp.VerificationResponse
	var fields map[string]json.RawMessage
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || json.Unmarshal(body, &accepted) != nil || json.Unmarshal(body, &fields) != nil || len(fields) != 3 || string(fields["quota"]) != "null" || !accepted.Valid || accepted.Principal == nil || accepted.Quota != nil {
		t.Fatal("real API-key HTTPS verification did not return its exact principal/null-quota shape", response.StatusCode)
	}
	after := observe()
	if after != (effects{sessions: before.sessions, issuances: before.issuances, keyCommands: before.keyCommands + 1}) {
		t.Fatal("unlimited HTTPS verification created a session or more than one native effect")
	}
	var command string
	var bindingWire, fingerprint []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT command_id,binding,fingerprint FROM identity_api_keys.command_effects
 WHERE tenant_id=$1 AND key_id=$2 AND convert_from(binding,'UTF8')::jsonb->>'OperationID'='identity.apikey.verify'`, otpTenant, string(record.ID)).Scan(&command, &bindingWire, &fingerprint); err != nil {
		t.Fatal("HTTP verification lacks its exact original native command", err)
	}
	var binding identity.CommandBinding
	if json.Unmarshal(bindingWire, &binding) != nil || string(binding.CommandID) != command || len(fingerprint) != 32 {
		t.Fatal("HTTP verification lost native outcome correlation")
	}
	query := apikey.VerificationReconcileQuery{AttemptID: apikey.VerificationAttemptID(command), TenantID: otpTenant, Original: identity.RecoveryQuery{CommandID: binding.CommandID, TenantID: binding.TenantID, UserID: binding.UserID, AnonymousFlowID: binding.AnonymousFlowID, ActorID: binding.ActorID, ActorKind: binding.ActorKind, OperationID: binding.OperationID}}
	copy(query.Fingerprint[:], fingerprint)
	original, err := owner.ReconcileVerifyAndConsume(ctx, query)
	if err != nil || original.Validate() != nil || original.State != apikey.VerificationAttemptNotApplicable || original.Outcome != identity.CommitOutcomeCommitted || original.Result == nil || original.Quota != nil || observe() != after {
		t.Fatal("HTTP verification lacks a committed unchanged native original result", err)
	}
	native := original.Result
	principal := accepted.Principal
	if principal.KeyID != native.Record.ID || principal.KeyID != record.ID || principal.TenantID != otpTenant || principal.Owner.Kind != "user" || principal.Owner.UserID != user || principal.Owner.OrganizationID != "" || principal.Owner.Version != native.Owner.Version() || !reflect.DeepEqual(principal.Permissions, native.Grant) || !reflect.DeepEqual(principal.Permissions, []string{"invoice.read"}) || !principal.VerifiedAt.Equal(native.VerifiedAt) || !principal.ValidUntil.Equal(native.ValidUntil) || native.ValidUntil.Sub(native.ReadStartedAt) > 20*time.Second {
		t.Fatal("HTTP principal differs from original native owner, grant or freshness")
	}
	revocationKey, err := identity.NewIdempotencyKey([]byte("reference-https-verification-revoke"))
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := owner.Revoke(ctx, apikey.Revocation{Authentication: caller, IdempotencyKey: revocationKey, KeyID: record.ID, ExpectedVersion: record.Version, Network: "127.0.0.1"})
	if err != nil || revoked.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine owner did not revoke the verified modern key", err)
	}
	wrong, err := apikey.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	wrongWire, err := wrong.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	var revokedDenial []byte
	for _, bearer := range []string{wire, wrongWire} {
		response, body := call(network, bearer)
		var denied struct {
			Valid bool   `json:"valid"`
			Error string `json:"error"`
		}
		var fields map[string]json.RawMessage
		if response.StatusCode != http.StatusUnauthorized || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || json.Unmarshal(body, &denied) != nil || json.Unmarshal(body, &fields) != nil || len(fields) != 2 || string(fields["valid"]) != "false" || denied.Valid || denied.Error != "invalid_key" {
			t.Fatal("revoked or unknown native key did not yield uniform credential-free invalidity", response.StatusCode)
		}
		if revokedDenial == nil {
			revokedDenial = body
		} else if !bytes.Equal(body, revokedDenial) {
			t.Fatal("native revocation denial discloses more than unknown-key invalidity")
		}
		current := observe()
		if current.sessions != after.sessions || current.issuances != after.issuances {
			t.Fatal("denied API-key verification issued a session")
		}
	}
}
