package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// SessionAccountSetSelectRequest borrows an already-issued sealed container
// cookie and exactly two original native slot cookies. It creates no container,
// enrollment, credential, synchronizer or key. CallerSlot identifies the original
// caller even on an exact retry after selection changed. CurrentCSRF and
// TargetCSRF are the original native synchronizers; the server alone proves
// authority, membership and the expected version. Cookie attributes are not
// transmitted. Do not mutate inputs or client configuration during the call.
// Client and Origin use PasswordLoginRequest's verified loopback TLS profile.
type SessionAccountSetSelectRequest struct {
	Client             *http.Client
	Origin             string
	Container          http.Cookie
	Slots              []http.Cookie
	CallerSlot         uint8
	CurrentCSRF        string
	TargetCSRF         string
	ContainerID        string
	TargetSessionID    string
	ExpectedSetVersion uint64
	RequestKey         string
}

// Format withholds all original request custody.
func (SessionAccountSetSelectRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SessionAccountSetSelectRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials.
func (SessionAccountSetSelectRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "session_account_set_select_serialization"}
}

// MarshalText denies implicit export of borrowed credentials.
func (SessionAccountSetSelectRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "session_account_set_select_serialization"}
}

// IdentitytestSessionAccountSetSelect sends one POST /v1/session/select-active
// using only explicit original custody. It is unavailable outside tests. It
// ignores and never updates Client.Jar, follows no redirects and never retries.
// To recover an uncertain result, the caller must explicitly repeat the same
// request, including the original caller slot, cookies, synchronizers and key.
// It does not enroll accounts, resolve active state or access native storage.
//
// The response is native, unread and untouched, including denials and redirects.
// Nil error means HTTP completion, not a committed selection. The caller must
// interpret the result and promptly close its body; never log the response or
// its credential-bearing Request. Test cleanup closes the body, cancels IO and
// closes only the owned cloned transport. Earlier context/client deadlines win
// over the shared eight-second bound, including body reads. Errors contain only
// fixed text or the original context error, never transport/custody details.
func IdentitytestSessionAccountSetSelect(owner testing.TB, ctx context.Context, req SessionAccountSetSelectRequest) (*http.Response, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return nil, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "context"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	invalid := identity.InvalidInputError{Field: "session_account_set_select"}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil || !validAccountSetSelectRequest(req) {
		return nil, invalid
	}
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		ContainerID        string `json:"containerID"`
		TargetSessionID    string `json:"targetSessionID"`
		ExpectedSetVersion uint64 `json:"expectedSetVersion"`
	}{req.ContainerID, req.TargetSessionID, req.ExpectedSetVersion})
	if err != nil {
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = nil
	owned := client.Transport.(*http.Transport)
	owned.Protocols = new(http.Protocols)
	owned.Protocols.SetHTTP1(true)
	owned.ForceAttemptHTTP2 = false
	owned.TLSNextProto = nil
	owned.TLSClientConfig.NextProtos = []string{"http/1.1"}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/session/select-active", bytes.NewReader(body))
	if err != nil {
		cancel()
		return nil, invalid
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Idempotency-Key", req.RequestKey)
	request.Header.Set("X-Account-Set-Caller-Slot", strconv.Itoa(int(req.CallerSlot)))
	request.Header.Set("X-CSRF-Token", req.CurrentCSRF)
	request.Header.Set("X-Account-Set-Target-CSRF", req.TargetCSRF)
	request.AddCookie(&req.Container)
	for _, cookie := range req.Slots {
		request.AddCookie(&cookie)
	}
	// The native key enables explicit caller retries, not net/http body replay.
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		err = passwordLoginError(ctx)
		cancel()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}

func validAccountSetSelectRequest(req SessionAccountSetSelectRequest) bool {
	if req.Container.Name != "__Host-identity-account-set" || req.Container.Value == "" || req.Container.Valid() != nil || len(req.Slots) != 2 || req.CallerSlot < 1 || req.CallerSlot > 8 || req.ExpectedSetVersion == 0 {
		return false
	}
	if !accountSetSelectLocator(req.ContainerID) || !accountSetSelectLocator(req.TargetSessionID) || len(req.RequestKey) < 16 || len(req.RequestKey) > 128 {
		return false
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return false
	}
	if _, err := session.ParseCSRFToken(req.CurrentCSRF); err != nil {
		return false
	}
	if _, err := session.ParseCSRFToken(req.TargetCSRF); err != nil {
		return false
	}
	callerPresent := false
	for i, cookie := range req.Slots {
		validName := false
		for slot := uint8(1); slot <= 8; slot++ {
			if cookie.Name == "__Host-identity-account-slot-"+strconv.Itoa(int(slot)) {
				validName = true
				callerPresent = callerPresent || slot == req.CallerSlot
			}
		}
		if !validName || cookie.Valid() != nil || i > 0 && cookie.Name == req.Slots[0].Name {
			return false
		}
		if _, err := session.ParseToken(cookie.Value); err != nil {
			return false
		}
	}
	return callerPresent
}

func accountSetSelectLocator(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i := range len(id) {
		if id[i] < 33 || id[i] > 126 {
			return false
		}
	}
	return true
}
