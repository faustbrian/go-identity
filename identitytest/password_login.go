package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"reflect"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// The selected Reference baseline limits request and decoded bodies to 16 KiB
// (reference/cmd/identity-baseline/graph.go); its ordinary client uses 8 seconds.
const (
	maximumPasswordLoginBytes = 16384
	maximumPasswordLoginTime  = 8 * time.Second
)

// PasswordLoginRequest selects only the existing Reference baseline's public
// password preauth/signin dialog. All inputs belong to a disposable local test.
// Origin is canonical https://127.0.0.1:<port>, without a trailing slash.
// CallbackURL is empty or an absolute same-origin path without query/fragment;
// it must match the server's selected password-flow callback exactly.
// Remember is optional: nil preserves the configured server default, false
// selects a browser session, and true selects a persistent session. The helper
// captures the choice once and sends it to both preauth and signin.
//
// Client must have an isolated *cookiejar.Jar and an explicit *http.Transport
// with fixture RootCAs and verified TLS, without proxies, custom dialers or
// protocol overrides. TLS ServerName must be empty or exactly 127.0.0.1 so
// certificate verification cannot select another identity. The helper clones
// the transport and client, uses the original jar, and never invokes the
// caller's redirect policy. Callers must
// not mutate configuration or share the jar with another concurrent dialog.
// Identifier and Password are borrowed credentials, not logged or retained in
// helper state. The original response's Request may contain them; do not log it.
type PasswordLoginRequest struct {
	Client      *http.Client
	Origin      string
	Identifier  string
	Password    string
	CallbackURL string
	Remember    *bool
}

// Projection of http/password.Signin's public request, without importing its
// server module or exposing a second configurable wire protocol.
type passwordLoginBody struct {
	FlowID      identity.PreAuthTransactionID `json:"flowID"`
	Identifier  string                        `json:"identifier"`
	Password    string                        `json:"password"`
	CallbackURL string                        `json:"callbackURL"`
	Remember    *bool                         `json:"remember,omitempty"`
}

// Format prevents diagnostic traversal of credentials, client and fixture data.
func (PasswordLoginRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PasswordLoginRequest([REDACTED])")
}

// MarshalJSON rejects implicit credential export. Only the explicit HTTP login
// operation serializes the selected native request, never this custody object.
func (PasswordLoginRequest) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identitytest: password login serialization denied")
}

// MarshalText rejects implicit credential export.
func (PasswordLoginRequest) MarshalText() ([]byte, error) {
	return nil, errors.New("identitytest: password login serialization denied")
}

// IdentitytestLogin performs exactly one public password preauth issuance and
// one password signin, with the original jar and exact Origin. It is unavailable
// outside tests. It does not create accounts, retry, follow redirects, select
// other login methods, sign credentials or bypass server admission.
//
// Successful preauth must disclose an issued, committed canonical flow before
// any password is sent. Its body is bounded and closed. The final *http.Response
// is returned untouched, including denials/challenges/redirects: nil error means
// the HTTP dialog completed, NOT that signin committed or authentication worked.
// The caller must assert the native outcome before NewSessionFixture adoption.
//
// Earlier context deadlines win; the entire dialog and final response reads
// have an eight-second maximum. The caller owns prompt response-body closure;
// test cleanup also closes it, cancels remaining IO and closes only the cloned
// transport's idle connections. It does not clear the caller's jar or sign out.
// Errors contain only fixed stage text or context errors, never response data,
// URLs, identifiers, passwords, transport errors or cookies.
func IdentitytestLogin(owner testing.TB, ctx context.Context, req PasswordLoginRequest) (*http.Response, error) {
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
	if req.Remember != nil {
		remember := *req.Remember
		req.Remember = &remember
	}
	origin, transport, err := validatePasswordLogin(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)

	flow, err := passwordLoginPreauth(ctx, client, origin, req.Remember)
	if err != nil {
		cancel()
		return nil, err
	}
	body, err := json.Marshal(passwordLoginBody{flow, req.Identifier, req.Password, req.CallbackURL, req.Remember})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		cancel()
		return nil, identity.InvalidInputError{Field: "login"}
	}
	response, err := loginPost(ctx, client, origin, "/v1/password/signin", body, "")
	if err != nil {
		cancel()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}

func validatePasswordLogin(req PasswordLoginRequest) (*url.URL, *http.Transport, error) {
	invalid := identity.InvalidInputError{Field: "login"}
	if len(req.Identifier) < 1 || len(req.Identifier) > 1024 || len(req.Password) < 1 || len(req.Password) > maximumPasswordLoginBytes || len(req.CallbackURL) > 2048 {
		return nil, nil, invalid
	}
	u, transport, err := validateLoginClient(req.Client, req.Origin)
	if err != nil {
		return nil, nil, err
	}
	if req.CallbackURL != "" {
		callback, err := url.Parse(req.CallbackURL)
		if err != nil || callback.Scheme != "https" || callback.Host != u.Host || callback.User != nil || callback.Opaque != "" || callback.RawQuery != "" || callback.ForceQuery || callback.Fragment != "" || callback.Path == "" {
			return nil, nil, invalid
		}
	}
	// Bound the actual encoded body before making even the preauth request.
	// JSON escaping can expand an otherwise bounded caller string sixfold.
	body, err := json.Marshal(passwordLoginBody{"", req.Identifier, req.Password, req.CallbackURL, req.Remember})
	// Canonical PreAuthTransactionID adds exactly 22 unescaped bytes; no flow
	// identity is invented for this size calculation (identity/id.go).
	if err != nil || len(body)+22 > maximumPasswordLoginBytes {
		return nil, nil, invalid
	}
	return u, transport, nil
}

func validateLoginClient(client *http.Client, origin string) (*url.URL, *http.Transport, error) {
	invalid := identity.InvalidInputError{Field: "login"}
	if client == nil {
		return nil, nil, invalid
	}
	jar, ok := client.Jar.(*cookiejar.Jar)
	if !ok || jar == nil {
		return nil, nil, invalid
	}
	return validateVerifiedLoopbackClient(client, origin)
}

func validateVerifiedLoopbackClient(client *http.Client, origin string) (*url.URL, *http.Transport, error) {
	invalid := identity.InvalidInputError{Field: "login"}
	if client == nil || len(origin) > 256 {
		return nil, nil, invalid
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport == nil {
		return nil, nil, invalid
	}
	if transport.Proxy != nil || transport.Dial != nil || transport.DialContext != nil || transport.DialTLS != nil || transport.DialTLSContext != nil || len(transport.TLSNextProto) != 0 {
		return nil, nil, invalid
	}
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.InsecureSkipVerify || transport.TLSClientConfig.RootCAs == nil {
		return nil, nil, invalid
	}
	if name := transport.TLSClientConfig.ServerName; name != "" && name != "127.0.0.1" {
		return nil, nil, invalid
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() != "127.0.0.1" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return nil, nil, invalid
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 || u.Host != "127.0.0.1:"+strconv.Itoa(port) || u.String() != origin {
		return nil, nil, invalid
	}
	return u, transport, nil
}

func newLoginClient(owner testing.TB, ctx context.Context, original *http.Client, transport *http.Transport) (context.Context, context.CancelFunc, *http.Client) {
	ctx, cancel := context.WithTimeout(ctx, maximumPasswordLoginTime)
	owner.Cleanup(cancel)
	owned := transport.Clone()
	owner.Cleanup(owned.CloseIdleConnections)
	client := *original
	client.Transport = owned
	client.Timeout = maximumPasswordLoginTime
	if original.Timeout > 0 && original.Timeout < client.Timeout {
		client.Timeout = original.Timeout
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return ctx, cancel, &client
}

func passwordLoginPreauth(ctx context.Context, client *http.Client, origin *url.URL, remember *bool) (identity.PreAuthTransactionID, error) {
	body, err := json.Marshal(struct {
		Method   string `json:"method"`
		Remember *bool  `json:"remember,omitempty"`
	}{Method: "password", Remember: remember})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return "", identity.InvalidInputError{Field: "login"}
	}
	response, err := loginPost(ctx, client, origin, "/v1/session/preauth-issue", body, "")
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", errors.New("identitytest: password preauth denied")
	}
	body, err = io.ReadAll(io.LimitReader(response.Body, maximumPasswordLoginBytes+1))
	if err != nil {
		return "", passwordLoginError(ctx)
	}
	var flow struct {
		Issued        bool   `json:"issued"`
		FlowID        string `json:"flowID"`
		CommitOutcome string `json:"commitOutcome"`
		Error         string `json:"error"`
	}
	if len(body) > maximumPasswordLoginBytes || json.Unmarshal(body, &flow) != nil || !flow.Issued || flow.CommitOutcome != "committed" || flow.Error != "" {
		return "", errors.New("identitytest: password preauth invalid")
	}
	id, err := identity.ParsePreAuthTransactionID(flow.FlowID)
	if err != nil {
		return "", errors.New("identitytest: password preauth invalid")
	}
	return id, nil
}

func loginPost(ctx context.Context, client *http.Client, origin *url.URL, path string, body []byte, sendKey string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+path, bytes.NewReader(body))
	if err != nil {
		return nil, identity.InvalidInputError{Field: "login"}
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	if sendKey != "" {
		request.Header.Set("Idempotency-Key", sendKey)
		// Keep server-side idempotency without making a sent body replayable
		// by net/http after a connection failure.
		request.GetBody = nil
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	return response, nil
}

func passwordLoginError(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return identity.UnavailableError{}
}
