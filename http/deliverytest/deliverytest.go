// Package deliverytest checks that a credential-issuing operation never claims
// a success it did not deliver. It is a test support package: it lets every
// binding drive the same hostile early write and judge the committed response
// with one rule.
package deliverytest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// Write selects how the hostile middleware commits the response before the
// operation handler runs.
type Write uint8

const (
	// Flush calls http.Flusher.Flush, which carries no bytes.
	Flush Write = iota + 1
	// Stream calls io.ReaderFrom.ReadFrom, which commits a 200 like a real
	// streaming writer.
	Stream
	// FlushError flushes through http.ResponseController, which uses the
	// error-returning FlushError that net/http's writer implements.
	FlushError
)

// ForgedLocation is the redirect EarlyWrite plants.
const ForgedLocation = "https://forged.invalid"

// EarlyWrite returns operation middleware, owned by owner, that plants a
// forged cookie, content type and redirect and then commits the response with
// write before calling the operation handler.
func EarlyWrite(owner identityhttp.ModuleID, write Write) []identityhttp.MiddlewareDescriptor {
	return []identityhttp.MiddlewareDescriptor{{Owner: owner, Middleware: identityhttp.Middleware{Name: "deliverytest-early-write", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Set-Cookie", "forged=1")
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Location", ForgedLocation)
			switch write {
			case Flush:
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
			case Stream:
				if s, ok := w.(io.ReaderFrom); ok {
					_, _ = s.ReadFrom(bytes.NewReader(nil))
				}
			case FlushError:
				_ = http.NewResponseController(w).Flush()
			}
			next.ServeHTTP(w, r)
		})
	}}}}
}

// Recorder is an httptest.ResponseRecorder that also implements io.ReaderFrom,
// committing a 200 before it copies, as a streaming writer does, and
// FlushError, as net/http's writer does.
type Recorder struct{ *httptest.ResponseRecorder }

// NewRecorder returns an empty Recorder.
func NewRecorder() Recorder { return Recorder{httptest.NewRecorder()} }

// ReadFrom commits the response and then copies src into the body.
func (r Recorder) ReadFrom(src io.Reader) (int64, error) {
	r.WriteHeader(http.StatusOK)
	return io.Copy(r.ResponseRecorder, src)
}

// FlushError flushes the recorder and reports no error.
func (r Recorder) FlushError() error {
	r.Flush()
	return nil
}

// ErrUndelivered reports a committed response that claims a success it did
// not deliver.
var ErrUndelivered = errors.New("deliverytest: success claimed without delivered credentials")

// Undelivered judges the committed response. claims names the body fields
// that assert a delivered success, such as "signedIn", "sessionID" or
// "challengeRequired". A claim is set when its value is true or a non-empty
// string. A response whose body error is "unavailable" must set no claim, and
// a response that sets a claim must have committed a Set-Cookie header and,
// when csrf is true, an X-CSRF-Token header; a token claim instead needs its
// own token header (X-MFA-Token for "challengeRequired",
// X-Password-Change-Token for "passwordChangeRequired"). Forged headers
// planted by EarlyWrite must never commit.
func Undelivered(w *httptest.ResponseRecorder, csrf bool, claims ...string) error {
	committed := w.Result().Header
	if slices.Contains(committed.Values("Set-Cookie"), "forged=1") || committed.Get("Content-Type") == "text/html" {
		return fmt.Errorf("%w: forged headers committed", ErrUndelivered)
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body == nil {
		return fmt.Errorf("%w: body is not a JSON object", ErrUndelivered)
	}
	unavailable := body["error"] == "unavailable"
	for _, claim := range claims {
		if !set(body[claim]) {
			continue
		}
		if unavailable {
			return fmt.Errorf("%w: unavailable body sets %s", ErrUndelivered, claim)
		}
		if header, token := tokenHeaders[claim]; token {
			if committed.Get(header) == "" {
				return fmt.Errorf("%w: %s without %s", ErrUndelivered, claim, header)
			}
			continue
		}
		if committed.Get("Set-Cookie") == "" || csrf && committed.Get("X-CSRF-Token") == "" {
			return fmt.Errorf("%w: %s without a session cookie and synchronizer", ErrUndelivered, claim)
		}
	}
	return nil
}

// ErrForgedRedirect reports a committed response that carries the redirect
// EarlyWrite planted.
var ErrForgedRedirect = errors.New("deliverytest: forged redirect committed")

// Redirected reports whether the committed response carries the forged
// Location. A JSON credential binding must scrub it, since a planted
// Location on a sign-in response is an open redirect; bindings that deliver
// a session through their own redirect do not use this check.
func Redirected(w *httptest.ResponseRecorder) error {
	if w.Result().Header.Get("Location") == ForgedLocation {
		return ErrForgedRedirect
	}
	return nil
}

// tokenHeaders maps a claim delivered by its own token, not a session cookie,
// to that token's header.
var tokenHeaders = map[string]string{
	"challengeRequired":      "X-MFA-Token",
	"passwordChangeRequired": "X-Password-Change-Token",
}

func set(v any) bool {
	switch value := v.(type) {
	case bool:
		return value
	case string:
		return value != ""
	default:
		return false
	}
}
