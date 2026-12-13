package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// SessionTransferEndpoint explicitly maps one caller-owned disposable verified
// loopback TLS Base to its configured canonical HTTPS DNS Origin. Only Host and
// Origin use the DNS authority: socket URL, certificate identity and response
// Request.URL retain Base. It never configures a resolver or proxy. Client uses
// PasswordLoginRequest's verified HTTP/1 transport profile; its jar is ignored.
type SessionTransferEndpoint struct {
	Client *http.Client
	Base   string
	Origin string
}

// Format withholds borrowed client configuration and fixture routing.
func (SessionTransferEndpoint) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SessionTransferEndpoint([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed fixture configuration.
func (SessionTransferEndpoint) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "session_transfer_serialization"}
}

// MarshalText denies implicit textual export of borrowed fixture configuration.
func (SessionTransferEndpoint) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "session_transfer_serialization"}
}

// SessionTransferRequest borrows an original ordinary source Session adopted
// from Source.Base, its stored CSRF synchronizer and distinct original native
// GenerateKey/ConsumeKey values. Source and Target must have distinct Base
// listeners and distinct configured DNS hostnames. The caller must already own
// the source authentication and both disposable Reference fixtures; supplying
// routing or parsing credentials grants no authority. Do not mutate inputs or
// client configuration during the dialog or final response read.
type SessionTransferRequest struct {
	Source, Target SessionTransferEndpoint
	Session        SessionFixture
	CSRF           string
	GenerateKey    string
	ConsumeKey     string
}

// Format withholds borrowed credentials, original keys and fixture routing.
func (SessionTransferRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SessionTransferRequest([REDACTED])")
}

// MarshalJSON denies implicit export of original credential custody.
func (SessionTransferRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "session_transfer_serialization"}
}

// MarshalText denies implicit textual export of original credential custody.
func (SessionTransferRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "session_transfer_serialization"}
}

// IdentitytestSessionTransfer performs the existing native three-request
// response-only transfer dialog. It opens one target preauth flow with
// method=transfer-target and no credentials, generates once at the source with
// the original session/CSRF and GenerateKey, then consumes once at the target
// with only its original flow cookie, unchanged opaque proof and ConsumeKey.
// It never follows redirects, automatically retries, consults or changes cookie
// jars, forwards the source cookie to the target, persists or returns the proof,
// or replays an uncertain operation. An unacknowledged, malformed or
// cookie-changing intermediate response stops the dialog before the next write.
// Native authorization, binding, freshness, original-key outcomes and one-use
// child delivery remain server-owned; wire validation establishes none of them.
//
// The final native consumption response is returned unread and unchanged,
// including any child bearer, denial, redirect or uncertain outcome. Nil error
// means only HTTP completion. Interpret that result and promptly close its body.
// Never log or serialize it: its body may contain a bearer and its Request
// retains the original target flow cookie and retry key. Request-body custody
// is non-replayable and erased on synchronized close; Go JSON parsing is not
// guaranteed erasable storage. No credential appears in a request URL or error.
//
// This function is unavailable outside tests. The shared eight-second deadline
// covers all three requests and final response reads; earlier caller/client
// bounds win. Test cleanup closes the body, cancels remaining IO and closes only
// cloned idle connections. It neither revokes the source nor creates an ordinary
// target cookie. Errors reveal fixed text or the original context error, never
// URLs, credentials, response material or transport details. Failure does not
// establish rollback, and a lost original proof or child is not redeliverable.
func IdentitytestSessionTransfer(owner testing.TB, ctx context.Context, req SessionTransferRequest) (*http.Response, error) {
	invalid := identity.InvalidInputError{Field: "session_transfer"}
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
	source, sourceTransport, err := sessionTransferRoute(req.Source)
	if err != nil {
		return nil, err
	}
	target, targetTransport, err := sessionTransferRoute(req.Target)
	if err != nil {
		return nil, err
	}
	sourceOrigin, _ := canonicalPasskeyReferenceOrigin(req.Source.Origin)
	targetOrigin, _ := canonicalPasskeyReferenceOrigin(req.Target.Origin)
	if source.endpoint.Host == target.endpoint.Host || sourceOrigin.Hostname() == targetOrigin.Hostname() || req.GenerateKey == req.ConsumeKey {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.GenerateKey)); err != nil {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.ConsumeKey)); err != nil {
		return nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	cookie, err := originalRefreshCookie(req.Session, &source.endpoint)
	if err != nil {
		return nil, err
	}
	if !isOriginalAuditReadCookie(cookie.Name) || cookie.Name == "__Host-identity_device" || cookie.Name == "__Host-identity_flow" {
		return nil, invalid
	}
	if _, err := session.ParseToken(cookie.Value); err != nil {
		return nil, invalid
	}
	ctx, cancelSource, sourceClient := newLoginClient(owner, ctx, req.Source.Client, sourceTransport)
	ctx, cancelTarget, targetClient := newLoginClient(owner, ctx, req.Target.Client, targetTransport)
	cancel := func() { cancelTarget(); cancelSource() }
	for _, client := range []*http.Client{sourceClient, targetClient} {
		client.Jar = nil
		transport := client.Transport.(*http.Transport)
		transport.Protocols = new(http.Protocols)
		transport.Protocols.SetHTTP1(true)
		transport.ForceAttemptHTTP2 = false
		transport.TLSNextProto = nil
		transport.TLSClientConfig.NextProtos = []string{"http/1.1"}
		transport.DisableCompression = true
	}
	preauth, err := sessionTransferPost(ctx, targetClient, target, "/v1/session/preauth-issue", "", "", nil, []byte(`{"method":"transfer-target"}`))
	if err != nil {
		cancel()
		return nil, err
	}
	flow, flowCookie, err := sessionTransferTargetFlow(ctx, preauth)
	if err != nil {
		cancel()
		return nil, err
	}
	wire, err := json.Marshal(struct {
		FlowID identity.PreAuthTransactionID `json:"flowID"`
	}{flow})
	if err != nil {
		cancel()
		return nil, invalid
	}
	generated, err := sessionTransferPost(ctx, sourceClient, source, "/v1/session/transfer-generate", req.GenerateKey, req.CSRF, &cookie, wire)
	if err != nil {
		cancel()
		return nil, err
	}
	wire, err = sessionTransferConsumeBody(ctx, generated, flow)
	if err != nil {
		cancel()
		return nil, err
	}
	response, err := sessionTransferPost(ctx, targetClient, target, "/v1/session/transfer-consume", req.ConsumeKey, "", &flowCookie, wire)
	if err != nil {
		cancel()
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		_ = response.Body.Close()
		cancel()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}

func sessionTransferRoute(endpoint SessionTransferEndpoint) (passkeyReferenceRoute, *http.Transport, error) {
	route, transport, err := newPasskeyReferenceRoute(endpoint.Client, endpoint.Base, endpoint.Origin)
	if err != nil {
		return passkeyReferenceRoute{}, nil, identity.InvalidInputError{Field: "session_transfer"}
	}
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return passkeyReferenceRoute{}, nil, identity.InvalidInputError{Field: "session_transfer"}
	}
	return route, transport, nil
}

func sessionTransferPost(ctx context.Context, client *http.Client, route passkeyReferenceRoute, path, key, csrf string, cookie *http.Cookie, wire []byte) (*http.Response, error) {
	body := &privacyExportDownloadRequestBody{wire: wire}
	defer body.Close()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, route.endpoint.String()+path, body)
	if err != nil || len(wire) > maximumPasswordLoginBytes {
		return nil, identity.InvalidInputError{Field: "session_transfer"}
	}
	if err := route.apply(request); err != nil {
		return nil, identity.InvalidInputError{Field: "session_transfer"}
	}
	request.Header.Set("Content-Type", "application/json")
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	if csrf != "" {
		request.Header.Set("X-CSRF-Token", csrf)
	}
	if cookie != nil {
		request.AddCookie(cookie)
	}
	request.ContentLength = int64(len(wire))
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	return response, nil
}

func sessionTransferTargetFlow(ctx context.Context, response *http.Response) (identity.PreAuthTransactionID, http.Cookie, error) {
	invalid := identity.UnavailableError{}
	fields, err := sessionTransferReadFields(ctx, response, "issued", "commandID", "flowID", "issuedAt", "expiresAt", "commitOutcome")
	if err != nil {
		return "", http.Cookie{}, err
	}
	defer clearSessionTransferFields(fields)
	var issued bool
	var command, flow, outcome string
	var issuedAt, expiresAt time.Time
	if json.Unmarshal(fields["issued"], &issued) != nil || !issued || json.Unmarshal(fields["commandID"], &command) != nil ||
		json.Unmarshal(fields["flowID"], &flow) != nil || json.Unmarshal(fields["commitOutcome"], &outcome) != nil || outcome != "committed" ||
		json.Unmarshal(fields["issuedAt"], &issuedAt) != nil || issuedAt.IsZero() ||
		json.Unmarshal(fields["expiresAt"], &expiresAt) != nil || !issuedAt.Before(expiresAt) {
		return "", http.Cookie{}, invalid
	}
	if _, err := identity.ParseCommandID(command); err != nil {
		return "", http.Cookie{}, invalid
	}
	id, err := identity.ParsePreAuthTransactionID(flow)
	if err != nil {
		return "", http.Cookie{}, invalid
	}
	headers := response.Header.Values("Set-Cookie")
	if len(headers) != 1 || len(headers[0]) > maximumSessionCookieValueBytes+1024 {
		return "", http.Cookie{}, invalid
	}
	cookie, err := http.ParseSetCookie(headers[0])
	// This is the native Reference transfer-target flow-cookie profile in
	// reference/session_transfer_journey_integration_test.go. Do not turn it
	// into an ordinary session, restart Max-Age or move it to the source host.
	if err != nil || cookie.Name != "__Host-identity_flow" || !cookie.Secure || !cookie.HttpOnly || cookie.Domain != "" || cookie.Path != "/" ||
		cookie.Partitioned || len(cookie.Unparsed) != 0 || cookie.SameSite != http.SameSiteLaxMode && cookie.SameSite != http.SameSiteStrictMode ||
		cookie.MaxAge < 1 || cookie.MaxAge > 300 || cookie.Expires.IsZero() || cookie.Expires.After(expiresAt) || expiresAt.Sub(cookie.Expires) >= 2*time.Second {
		return "", http.Cookie{}, invalid
	}
	if _, err := session.ParseToken(cookie.Value); err != nil {
		return "", http.Cookie{}, invalid
	}
	return id, http.Cookie{Name: cookie.Name, Value: cookie.Value}, nil
}

func sessionTransferConsumeBody(ctx context.Context, response *http.Response, flow identity.PreAuthTransactionID) ([]byte, error) {
	fields, err := sessionTransferReadFields(ctx, response, "commitOutcome", "commandID", "proof", "expiresAt")
	if err != nil {
		return nil, err
	}
	defer clearSessionTransferFields(fields)
	invalid := identity.UnavailableError{}
	if len(response.Header.Values("Set-Cookie")) != 0 {
		return nil, invalid
	}
	var command, proof, outcome string
	var expires time.Time
	if json.Unmarshal(fields["commitOutcome"], &outcome) != nil || outcome != "committed" ||
		json.Unmarshal(fields["commandID"], &command) != nil || json.Unmarshal(fields["proof"], &proof) != nil || len(proof) == 0 || len(proof) > maximumPasswordLoginBytes ||
		json.Unmarshal(fields["expiresAt"], &expires) != nil || expires.IsZero() {
		return nil, invalid
	}
	if _, err := identity.ParseCommandID(command); err != nil {
		return nil, invalid
	}
	return json.Marshal(struct {
		FlowID identity.PreAuthTransactionID `json:"flowID"`
		Proof  string                        `json:"proof"`
	}{flow, proof})
}

func sessionTransferReadFields(ctx context.Context, response *http.Response, names ...string) (map[string]json.RawMessage, error) {
	defer response.Body.Close()
	invalid := identity.UnavailableError{}
	if response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Content-Type") != "application/json" {
		return nil, invalid
	}
	wire, err := io.ReadAll(io.LimitReader(response.Body, maximumPasswordLoginBytes+1))
	defer clear(wire)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(wire) > maximumPasswordLoginBytes {
		return nil, invalid
	}
	allowed := make(map[string]bool, len(names))
	for _, name := range names {
		allowed[name] = true
	}
	fields := make(map[string]json.RawMessage, len(names))
	valid := false
	defer func() {
		if !valid {
			clearSessionTransferFields(fields)
		}
	}()
	decoder := json.NewDecoder(bytes.NewReader(wire))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, invalid
	}
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || !allowed[name] || fields[name] != nil {
			return nil, invalid
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return nil, invalid
		}
		fields[name] = value
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || len(fields) != len(names) {
		return nil, invalid
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, invalid
	}
	valid = true
	return fields, nil
}

func clearSessionTransferFields(fields map[string]json.RawMessage) {
	for _, wire := range fields {
		clear(wire)
	}
}
