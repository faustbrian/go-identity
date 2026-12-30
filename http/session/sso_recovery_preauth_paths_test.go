package sessionhttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// editedRecoveryOwner runs the fixture owner, then edits its result.
type editedRecoveryOwner struct {
	inner *ssoRecoveryPreAuthOwner
	edit  func(*sessionhttp.SSORecoveryPreAuthResult)
}

func (o editedRecoveryOwner) BeginSSORecoveryPreAuth(
	ctx context.Context,
	r sessionhttp.SSORecoveryPreAuthRequest,
) (sessionhttp.SSORecoveryPreAuthResult, error) {
	out, err := o.inner.BeginSSORecoveryPreAuth(ctx, r)
	o.edit(&out)
	return out, err
}

// recoveryBody rewrites one member of the fixture's valid recovery body.
func recoveryBody(t *testing.T, body, member string, value any) string {
	t.Helper()
	fields := map[string]any{}
	if err := json.Unmarshal([]byte(body), &fields); err != nil || fields == nil {
		t.Fatal("the fixture body is not a JSON object", err)
	}
	fields[member] = value
	out, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestSSORecoveryPreAuthRefusesMalformedMembersBeforeTheOwner(t *testing.T) {
	c, owner, body := ssoRecoveryPreAuthFixture(t)
	h, err := sessionhttp.NewPreAuthHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	for name, sent := range map[string]string{
		"numeric organization": recoveryBody(t, body, "organizationID", 7),
		"empty organization":   recoveryBody(t, body, "organizationID", ""),
		"long organization": recoveryBody(
			t,
			body,
			"organizationID",
			strings.Repeat("o", 129),
		),
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, preAuthHTTPRequest(sent))
		if w.Code != 400 ||
			w.Body.String() != preAuthErrorBody(t, "invalid_request") ||
			owner.calls != 0 {
			t.Fatalf("%s: status=%d body=%s", name, w.Code, w.Body)
		}
	}
}

func TestSSORecoveryPreAuthInProgressIsRetryableWithoutCookie(t *testing.T) {
	c, owner, body := ssoRecoveryPreAuthFixture(t)
	c.SSORecovery.Owner = editedRecoveryOwner{
		inner: owner,
		edit: func(out *sessionhttp.SSORecoveryPreAuthResult) {
			out.CommitOutcome, out.RetryAfter = identity.CommitOutcomeInProgress, 1500*
				time.Millisecond
		},
	}
	h, err := sessionhttp.NewPreAuthHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, preAuthHTTPRequest(body))
	var out sessionhttp.PreAuthResponse
	if w.Code != http.StatusConflict ||
		json.Unmarshal(w.Body.Bytes(), &out) != nil ||
		out.Error != "in_progress" ||
		out.CommitOutcome != "in_progress" ||
		out.Issued ||
		out.CommandID != owner.request.CommandID ||
		w.Header().Get("Retry-After") != "2" ||
		len(w.Result().Cookies()) != 0 {
		t.Fatalf(
			"status=%d retry=%q body=%s",
			w.Code,
			w.Header().Get("Retry-After"),
			w.Body,
		)
	}
}

func TestSSORecoveryPreAuthRefusesAFlowForAnotherPolicyRevision(t *testing.T) {
	control, controlOwner, controlBody := ssoRecoveryPreAuthFixture(t)
	controlHandler, err := sessionhttp.NewPreAuthHandler(control)
	if err != nil {
		t.Fatal(err)
	}
	issued := httptest.NewRecorder()
	controlHandler.ServeHTTP(issued, preAuthHTTPRequest(controlBody))
	if issued.Code != http.StatusOK || len(issued.Result().Cookies()) != 1 || controlOwner.calls != 1 {
		t.Fatalf("the matching revision did not issue: status=%d", issued.Code)
	}
	c, owner, body := ssoRecoveryPreAuthFixture(t)
	c.SSORecovery.PolicyVersion = 4
	h, err := sessionhttp.NewPreAuthHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, preAuthHTTPRequest(body))
	var out sessionhttp.PreAuthResponse
	if w.Code != http.StatusServiceUnavailable ||
		json.Unmarshal(w.Body.Bytes(), &out) != nil ||
		out.Error != "unavailable" ||
		out.CommitOutcome != "committed" ||
		out.Issued ||
		out.FlowID != "" ||
		owner.calls != 1 ||
		len(w.Result().Cookies()) != 0 {
		t.Fatalf(
			"a flow under policy revision 3 answered a revision 4 configuration: status=%d body=%s",
			w.Code,
			w.Body,
		)
	}
}

// The token handed to the reveal callback must still be unrevealed, and
// the flow must still be live when the callback checks it a second time.
func TestSSORecoveryPreAuthRevealRefusesARevealedTokenOrAFlowExpiredMidCallback(t *testing.T) {
	for _, name := range []string{"revealed token", "expired mid callback"} {
		t.Run(
			name,
			func(t *testing.T) {
				c, owner, body := ssoRecoveryPreAuthFixture(t)
				start := c.Now()
				armed, reads := false, 0
				c.Now = func() time.Time {
					if armed {
						reads++
						if reads >= 2 {
							return start.Add(5 * time.Minute)
						}
					}
					return start
				}
				c.SSORecovery.Owner = editedRecoveryOwner{
					inner: owner,
					edit: func(out *sessionhttp.SSORecoveryPreAuthResult) {
						reveal := out.Reveal
						out.Reveal = func(
							ctx context.Context,
							use func(
								context.Context,
								session.Token,
								http.Cookie,
							) error,
						) error {
							return reveal(
								ctx,
								func(
									ctx context.Context,
									token session.Token,
									cookie http.Cookie,
								) error {
									if name ==
										"revealed token" {
										_, _ = token.Reveal()
									} else {
										armed = true
									}
									return use(
										ctx,
										token,
										cookie,
									)
								},
							)
						}
					},
				}
				h, err := sessionhttp.NewPreAuthHandler(c)
				if err != nil {
					t.Fatal(err)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, preAuthHTTPRequest(body))
				var out sessionhttp.PreAuthResponse
				if w.Code != http.StatusServiceUnavailable ||
					json.Unmarshal(w.Body.Bytes(), &out) != nil ||
					out.Error != "unavailable" ||
					out.CommitOutcome != "committed" ||
					out.Issued ||
					out.FlowID == "" ||
					owner.calls != 1 ||
					len(w.Result().Cookies()) != 0 {
					t.Fatalf("status=%d body=%s", w.Code, w.Body)
				}
				if name == "expired mid callback" && reads < 2 {
					t.Fatal(
						"the callback never read the clock a second time",
						reads,
					)
				}
			},
		)
	}
}
