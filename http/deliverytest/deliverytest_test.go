package deliverytest_test

import (
	"errors"
	"net/http"
	"testing"

	"go.uber.org/goleak"

	"github.com/faustbrian/go-identity/http/deliverytest"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

// respond builds a committed response with the given headers and body.
func respond(status int, headers map[string]string, body string) deliverytest.Recorder {
	w := deliverytest.NewRecorder()
	for name, value := range headers {
		w.Header().Set(name, value)
	}
	w.WriteHeader(status)
	_, _ = w.WriteString(body)
	return w
}

func TestUndeliveredJudgesTheCommittedResponse(t *testing.T) {
	session := map[string]string{"Set-Cookie": "s=1", "X-CSRF-Token": "t", "Content-Type": "application/json"}
	for _, tc := range []struct {
		name    string
		w       deliverytest.Recorder
		csrf    bool
		claims  []string
		failing bool
	}{
		{"delivered session", respond(200, session, `{"signedIn":true,"sessionID":"s"}`), true, []string{"signedIn", "sessionID"}, false},
		{"demoted body", respond(200, nil, `{"signedIn":false,"sessionID":"","error":"unavailable"}`), true, []string{"signedIn", "sessionID"}, false},
		{"claim without cookie", respond(200, nil, `{"signedIn":true}`), true, []string{"signedIn"}, true},
		{"session id without synchronizer", respond(200, map[string]string{"Set-Cookie": "s=1"}, `{"sessionID":"s"}`), true, []string{"sessionID"}, true},
		{"cookie-only profile", respond(200, map[string]string{"Set-Cookie": "s=1"}, `{"verified":true}`), false, []string{"verified"}, false},
		{"unavailable with a claim", respond(200, session, `{"signedIn":true,"error":"unavailable"}`), true, []string{"signedIn"}, true},
		{"delivered challenge", respond(200, map[string]string{"X-MFA-Token": "m"}, `{"challengeRequired":true}`), true, []string{"challengeRequired"}, false},
		{"challenge without token", respond(200, nil, `{"challengeRequired":true}`), true, []string{"challengeRequired"}, true},
		{"delivered required change", respond(200, map[string]string{"X-Password-Change-Token": "p"}, `{"passwordChangeRequired":true}`), true, []string{"passwordChangeRequired"}, false},
		{"required change without token", respond(200, map[string]string{"Set-Cookie": "s=1", "X-CSRF-Token": "t"}, `{"passwordChangeRequired":true}`), true, []string{"passwordChangeRequired"}, true},
		{"forged cookie", respond(200, map[string]string{"Set-Cookie": "forged=1"}, `{}`), true, nil, true},
		{"forged cookie after a real one", respondCookies(200, []string{"s=1", "forged=1"}, `{}`), true, nil, true},
		{"forged content type", respond(200, map[string]string{"Content-Type": "text/html"}, `{}`), true, nil, true},
		{"not json", respond(200, nil, `ok`), true, nil, true},
		{"null body", respond(200, nil, `null`), true, nil, true},
		{"non-claim values", respond(200, nil, `{"signedIn":1,"sessionID":null}`), true, []string{"signedIn", "sessionID"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := deliverytest.Undelivered(tc.w.ResponseRecorder, tc.csrf, tc.claims...)
			if (err != nil) != tc.failing || err != nil && !errors.Is(err, deliverytest.ErrUndelivered) {
				t.Fatal("wrong verdict", err)
			}
		})
	}
}

func respondCookies(status int, cookies []string, body string) deliverytest.Recorder {
	w := deliverytest.NewRecorder()
	for _, cookie := range cookies {
		w.Header().Add("Set-Cookie", cookie)
	}
	w.WriteHeader(status)
	_, _ = w.WriteString(body)
	return w
}

func TestRedirectedReportsOnlyThePlantedRedirect(t *testing.T) {
	if err := deliverytest.Redirected(respond(200, map[string]string{"Location": deliverytest.ForgedLocation}, `{}`).ResponseRecorder); !errors.Is(err, deliverytest.ErrForgedRedirect) {
		t.Fatal("the planted redirect was not reported", err)
	}
	for _, location := range []string{"", "https://app.example/next"} {
		if err := deliverytest.Redirected(respond(200, map[string]string{"Location": location}, `{}`).ResponseRecorder); err != nil {
			t.Fatal("a non-planted redirect was reported", location, err)
		}
	}
}

func TestEarlyWriteCommitsBeforeTheHandler(t *testing.T) {
	for _, write := range []deliverytest.Write{deliverytest.Flush, deliverytest.Stream, deliverytest.FlushError} {
		descriptors := deliverytest.EarlyWrite("identity/test", write)
		if len(descriptors) != 1 || descriptors[0].Owner != "identity/test" {
			t.Fatal("unexpected descriptor", descriptors)
		}
		var committedFirst bool
		w := deliverytest.NewRecorder()
		handler := descriptors[0].Middleware.Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			committedFirst = w.Flushed || w.Code == http.StatusOK && w.Result().Header.Get("Set-Cookie") == "forged=1"
		}))
		handler.ServeHTTP(w, &http.Request{})
		if !committedFirst || w.Result().Header.Get("Set-Cookie") != "forged=1" || w.Result().Header.Get("Location") != deliverytest.ForgedLocation {
			t.Fatal("the early write did not commit forged headers before the handler", write)
		}
	}
	// A writer with neither capability is left uncommitted.
	descriptors := deliverytest.EarlyWrite("identity/test", deliverytest.Stream)
	plain := &plainWriter{header: http.Header{}}
	descriptors[0].Middleware.Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(plain, &http.Request{})
	if plain.status != 0 {
		t.Fatal("a plain writer was committed")
	}
	descriptors = deliverytest.EarlyWrite("identity/test", deliverytest.Flush)
	descriptors[0].Middleware.Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(plain, &http.Request{})
	if plain.status != 0 {
		t.Fatal("a plain writer was committed")
	}
}

type plainWriter struct {
	header http.Header
	status int
}

func (p *plainWriter) Header() http.Header         { return p.header }
func (p *plainWriter) Write(b []byte) (int, error) { return len(b), nil }
func (p *plainWriter) WriteHeader(status int)      { p.status = status }
