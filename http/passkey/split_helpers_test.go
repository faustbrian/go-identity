package passkeyhttp

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
	passkey "github.com/faustbrian/go-passkey"
)

func TestCookieCredentialRefusesAMalformedToken(t *testing.T) {
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := token.Reveal()
	if credential, err := cookieCredential(wire); err != nil || credential.Kind() != session.CredentialCookie {
		t.Fatal("a well-formed cookie token was refused", err)
	}
	if _, err := cookieCredential("short"); err == nil {
		t.Fatal("a malformed cookie token was accepted")
	}
}

func TestRevealedSessionWireRefusesAnUnrevealableToken(t *testing.T) {
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	if wire, err := revealedSessionWire(token); err != nil || wire == "" {
		t.Fatal("an issued token was not revealed", err)
	}
	if wire, err := revealedSessionWire(session.Token{}); err == nil || wire != "" {
		t.Fatal("a zero token was revealed")
	}
}

func TestChallengeWireAdmitsOnlyABoundedVisibleToken(t *testing.T) {
	valid := strings.Repeat("a", 32)
	if wire, err := challengeWire([]byte(valid)); err != nil || wire != valid {
		t.Fatal("a valid challenge wire was refused", err)
	}
	for name, wire := range map[string]string{
		"too short": strings.Repeat("a", 31),
		"too long":  strings.Repeat("a", 4097),
		"space":     strings.Repeat("a", 31) + " ",
		"control":   strings.Repeat("a", 31) + "\n",
		"non-ascii": strings.Repeat("a", 31) + "\xff",
	} {
		if got, err := challengeWire([]byte(wire)); !errors.Is(err, identityhttp.ErrUnavailable) || got != "" {
			t.Fatal("an invalid challenge wire was admitted", name)
		}
	}
}

func TestSessionEnrollmentReceiptRefusesAnUnboundRequest(t *testing.T) {
	receipt := enrollmentObservation(t, 0, identity.CommitOutcomeCommitted)
	if validSessionEnrollmentReceipt(receipt, receipt.Binding.CommandID, passkey.SessionEnrollmentRequest{}, 0) {
		t.Fatal("a receipt was accepted for an unbound enrollment request")
	}
}

// The tenant-isolation refusal: a current session read is usable only for its
// own tenant and only while still valid.
func TestCurrentSessionInRefusesAnotherTenantAndALapse(t *testing.T) {
	c, _, _, cookie, _, _ := registrationFixture(t)
	credential, err := cookieCredential(cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	read, err := c.Sessions.Get(t.Context(), session.GetRequest{TenantID: "tenant-a", Credential: credential})
	if err != nil || !read.Authenticated {
		t.Fatal("the fixture session did not authenticate", err)
	}
	now := c.Now()
	if spec, ok := currentSessionIn(read, now, "tenant-a"); !ok || spec.TenantID != "tenant-a" || spec.UserID != "user-a" {
		t.Fatal("the session's own tenant was refused")
	}
	if _, ok := currentSessionIn(read, now, "tenant-b"); ok {
		t.Fatal("a session was admitted for another tenant")
	}
	if _, ok := currentSessionIn(read, now.Add(time.Hour), "tenant-a"); ok {
		t.Fatal("a lapsed session was admitted")
	}
	if _, ok := currentSessionIn(session.GetResult{}, now, "tenant-a"); ok {
		t.Fatal("an unauthenticated read was admitted")
	}
}

// A session store that answers a tenant-a lookup with another tenant's session
// never reaches the native list. The session owner itself refuses the foreign
// record (the request is unauthenticated), and currentSessionIn's tenant clause
// is pinned directly above as the handler's own defense in depth.
func TestListHandlerRefusesAnotherTenantsSession(t *testing.T) {
	c, owner, reader, cookie := inventoryFixture(t)
	foreign, _ := passkeyIssue(t, c.SessionCookie, c.Now(), func(s *issuedSessionSpec) {
		s.tenant, s.proof.Tenant, s.csrfFor.TenantID = "tenant-b", "tenant-b", "tenant-b"
	})
	reader.observation.Session = foreign.Session
	h, err := NewListHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, listRequest(cookie, ""))
	// SessionService.Get answers a foreign-tenant record as unauthenticated
	// (go-identity/session service.go:521), so the request is refused as 401.
	if w.Code != http.StatusUnauthorized || owner.calls != 0 || reader.reads != 1 {
		t.Fatal("another tenant's session reached the native list", w.Code, owner.calls, w.Body.String())
	}
}
