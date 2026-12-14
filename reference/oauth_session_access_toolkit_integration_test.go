//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

func TestReferencePostgresOAuthSessionAccessToolkit(t *testing.T) {
	binary := os.Getenv("IDENTITYTEST_REFERENCE_OAUTH_SESSION_ACCESS_BINARY")
	if binary == "" {
		t.Skip("no isolated private session access toolkit selected")
	}
	if !filepath.IsAbs(binary) {
		t.Fatal("private session access toolkit requires an absolute isolated test binary")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthSessionAccess: true, oauthSessionAccessToolkit: true,
	})
}

func proveReferenceOAuthSessionAccessToolkit(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, owner reference.OAuthSessionAccess, client *http.Client, origin string, cookie *http.Cookie, csrf string, user identity.UserID, withdraw func(context.Context) error) {
	t.Helper()
	if !referenceAdminInventoryLoopbackOrigin(origin) {
		t.Fatal("private session access toolkit requires the original verified loopback graph")
	}
	token, err := session.ParseToken(cookie.Value)
	if err != nil {
		t.Fatal("original private session browser unavailable")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal("original private session cookie unavailable")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal("native private session reader unavailable")
	}
	original, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !original.Authenticated {
		t.Fatal("native private session source is not authenticated")
	}
	bindings, err := original.Session.Bindings()
	if err != nil || bindings.UserID != user || bindings.Authentication.Proof.Method != "password" {
		t.Fatal("private session toolkit lost its original password source")
	}
	sessionSnapshot := func() string {
		t.Helper()
		var snapshot string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(to_jsonb(s),to_jsonb(f),u.authority_version::text,u.identifier_version::text,u.credential_version::text)::text
FROM session_store.sessions s JOIN session_store.families f USING(tenant_id,family_id)
JOIN identity.users u ON u.tenant_id=s.tenant_id AND u.user_id=s.user_id
WHERE s.tenant_id=$1 AND s.session_id=$2`, otpTenant, bindings.SessionID).Scan(&snapshot); err != nil {
			t.Fatal("original private session and family snapshot unavailable")
		}
		return snapshot
	}
	originalSession := sessionSnapshot()
	// Obtain trust from the already-verified native server, without creating
	// another trust identity or enabling an unselected standard OAuth route.
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/.well-known/openid-configuration", nil)
	if err != nil {
		t.Fatal("cannot construct native private-profile HTTPS read")
	}
	response, err := client.Do(request)
	if err != nil || response == nil {
		t.Fatal("native private-profile HTTPS read failed")
	}
	readBytes, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 32769))
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil || readBytes > 32768 || response.StatusCode != http.StatusNotFound || response.TLS == nil ||
		len(response.TLS.VerifiedChains) == 0 || len(response.TLS.PeerCertificates) == 0 {
		t.Fatal("private profile lost verified HTTPS or exposed unselected discovery")
	}
	certificate := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: response.TLS.PeerCertificates[0].Raw}))

	var mu sync.Mutex
	var accessToken string
	var accepted, denied bool
	resourceErrors := make(chan error, 2)
	resourceServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fail := func() {
			select {
			case resourceErrors <- errors.New("native resource rejected the toolkit journey"):
			default:
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		if r.Method != http.MethodGet || r.URL.Path != "/identity" || len(r.Cookies()) != 0 || denied {
			fail()
			return
		}
		bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		principal, verifyErr := owner.Verify(r.Context(), oauth.ResourceVerifyRequest{AccessToken: bearer, Scope: "identity:read"})
		if !accepted {
			if verifyErr != nil || bearer == "" || principal.TenantID() != otpTenant || principal.Subject() != user ||
				principal.Resource() != "https://resource.example" || principal.RequireScope("identity:read") != nil {
				fail()
				return
			}
			if withdraw(r.Context()) != nil {
				fail()
				return
			}
			accessToken, accepted = bearer, true
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if bearer != accessToken || !errors.Is(verifyErr, oauth.ErrInvalidResourceToken) {
			fail()
			return
		}
		denied = true
		w.WriteHeader(http.StatusUnauthorized)
	}))
	resourceServer.Config.ReadHeaderTimeout = time.Second
	resourceServer.Config.ReadTimeout = 5 * time.Second
	resourceServer.Config.WriteTimeout = 6 * time.Second
	resourceServer.Config.IdleTimeout = time.Second
	resourceServer.StartTLS()
	t.Cleanup(resourceServer.Close)
	resourceCertificate := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: resourceServer.Certificate().Raw}))
	input := referenceOAuthSessionAccessToolkitInput{
		Origin: origin, Certificate: certificate, CookieName: cookie.Name, CookieValue: cookie.Value, CSRF: csrf,
		PrepareKey: "reference-toolkit-private-session-prepare", ExchangeKey: "reference-toolkit-private-session-exchange",
		ResourceOrigin: resourceServer.URL, ResourceCertificate: resourceCertificate,
	}
	runReferenceOAuthSessionAccessToolkit(t, ctx, os.Getenv("IDENTITYTEST_REFERENCE_OAUTH_SESSION_ACCESS_BINARY"), input)
	mu.Lock()
	completed := accepted && denied
	accessToken = ""
	mu.Unlock()
	select {
	case <-resourceErrors:
		t.Fatal("native resource did not verify original private access and consent withdrawal")
	default:
	}
	if !completed || sessionSnapshot() != originalSession {
		t.Fatal("external private session access did not complete native resource checks or changed original session authority")
	}
	current, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !current.Authenticated {
		t.Fatal("private access or consent withdrawal invalidated the original password session")
	}
	var issuances, proofs, uses, mappings, commands, charges int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
(SELECT count(*) FROM oauth_private_store.session_access_issuances),
(SELECT count(*) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND purpose='identity.oauth-server.session-token'),
(SELECT COALESCE(sum(uses),0) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND purpose='identity.oauth-server.session-token' AND state='finalized'),
(SELECT count(*) FROM identity.request_key_mappings WHERE tenant_id=$1 AND actor_id=$2 AND route_id IN ('identity.oauth-server.session-token-prepare','identity.oauth-server.session-token')),
(SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose IN ('identity.oauth-server.session-token-prepare','identity.oauth-server.session-token')),
(SELECT count(*) FROM risk_store.counter_charges WHERE tenant_id=$1 AND operation IN ('identity.oauth-server.session-token-prepare','identity.oauth-server.session-token'))`,
		otpTenant, string(user)).Scan(&issuances, &proofs, &uses, &mappings, &commands, &charges); err != nil ||
		issuances != 1 || proofs != 1 || uses != 1 || mappings != 2 || commands != 2 || charges != 2 {
		t.Fatal("toolkit original-key repeats did not retain one native proof consumption, issuance and budget charge per command")
	}
}

type referenceOAuthSessionAccessToolkitInput struct {
	Origin, Certificate, CookieName, CookieValue, CSRF, PrepareKey, ExchangeKey, ResourceOrigin, ResourceCertificate string
}

func runReferenceOAuthSessionAccessToolkit(t *testing.T, ctx context.Context, binary string, input referenceOAuthSessionAccessToolkitInput) {
	t.Helper()
	wire, err := json.Marshal(input)
	defer clear(wire)
	if err != nil || len(wire) > 32768 || !filepath.IsAbs(binary) {
		t.Fatal("invalid bounded private session access fixture input")
	}
	bounded, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	child := exec.CommandContext(bounded, binary, "-test.run=^TestReferenceOAuthSessionAccessLoopback$", "-test.count=1", "-test.timeout=42s", "-test.v")
	child.Env = []string{"IDENTITYTEST_REFERENCE_OAUTH_SESSION_ACCESS_STDIN=1"}
	child.Stdin = bytes.NewReader(wire)
	child.Stderr = io.Discard
	child.WaitDelay = time.Second
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal("cannot open bounded private session access child output")
	}
	defer stdout.Close()
	if err := child.Start(); err != nil {
		t.Fatal("cannot start isolated private session access child")
	}
	waited := false
	defer func() {
		if !waited {
			cancel()
			_ = child.Wait()
		}
	}()
	const outputLimit = 32 << 10
	output, readErr := io.ReadAll(io.LimitReader(stdout, outputLimit+1))
	defer clear(output)
	if readErr != nil || len(output) > outputLimit {
		cancel()
	}
	waitErr := child.Wait()
	waited = true
	if waitErr != nil || readErr != nil || len(output) > outputLimit {
		t.Fatal("isolated private session access child did not complete successfully within bounds")
	}
	for _, value := range []string{input.CookieValue, input.CSRF, input.PrepareKey, input.ExchangeKey} {
		if value == "" || bytes.Contains(output, []byte(value)) {
			t.Fatal("private session access child output disclosed original private input custody")
		}
	}
	if bytes.Count(output, []byte("identitytest private session access verified")) != 1 {
		t.Fatal("private session access child did not confirm its original native journey")
	}
}
