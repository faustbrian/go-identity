package identitytest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// MagicLinkLoginRequest selects an existing account's native signin-only
// magic-link dialog. Client and Origin have PasswordLoginRequest's verified
// loopback TLS, original isolated browser jar and no-concurrent-mutation rules.
// CallbackURL and DeliveryEndpointURL must be the fixture's configured canonical
// same-origin HTTPS endpoints, without query or fragment. They select the native
// post-signin callback and delivered fragment-link landing endpoint respectively.
// The helper never visits either endpoint.
//
// RequestCommandID and ConsumeCommandID are caller-owned, canonical and distinct;
// RequestKey is the caller's stable initiation Idempotency-Key. Preserve all
// original inputs after uncertainty. Recipient must be an exact confirmed
// disposable fixture address, with no pending or concurrent magic-link request.
// Capture reads that fixture's private Reference mailbox and bare-link template.
// The mailbox has no request-command metadata: absence before initiation and
// isolated fixture ownership prevent stale selection, but do not authenticate
// command or preauth binding. Native consumption remains that authority.
type MagicLinkLoginRequest struct {
	Client              *http.Client
	Origin              string
	Recipient           string
	CallbackURL         string
	DeliveryEndpointURL string
	RequestKey          string
	RequestCommandID    identity.CommandID
	ConsumeCommandID    identity.CommandID
	Capture             VerificationMailCapture
}

// Format prevents diagnostics from traversing private fixture and proof custody.
func (MagicLinkLoginRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.MagicLinkLoginRequest([REDACTED])")
}

// MarshalJSON denies implicit export of private browser and initiation inputs.
func (MagicLinkLoginRequest) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identitytest: magic-link login serialization denied")
}

// MarshalText denies implicit export of private fixture inputs.
func (MagicLinkLoginRequest) MarshalText() ([]byte, error) {
	return nil, errors.New("identitytest: magic-link login serialization denied")
}

type magicLinkLoginRequestBody struct {
	CommandID   identity.CommandID            `json:"commandID"`
	Email       string                        `json:"email"`
	Intent      string                        `json:"intent"`
	CallbackURL string                        `json:"callbackURL"`
	PreAuthID   identity.PreAuthTransactionID `json:"preAuthID"`
}

type magicLinkLoginConsumeBody struct {
	CommandID   identity.CommandID            `json:"commandID"`
	PreAuthID   identity.PreAuthTransactionID `json:"preAuthID"`
	Token       string                        `json:"token"`
	CallbackURL string                        `json:"callbackURL"`
}

// IdentitytestMagicLinkLogin performs one method:magic-link public preauth, one
// keyed signin-only initiation and one explicit POST consumption with the original
// flow and browser jar. It is unavailable outside tests. It never creates an
// account, signs or invents proof, changes server state directly, follows a
// redirect, visits a landing link, retries or registers a bypass route.
//
// Preauth must disclose a canonical committed flow and initiation a committed
// accepted canonical command before waiting for the delivered exact-recipient,
// exact-endpoint fragment link. Current pre-existing or ambiguous magic-link
// mail fails closed. Recognized native signup links and sign-in codes may coexist;
// other current matching-recipient mail fails closed. Capture retains delivered
// expiry, not a renewed lifetime. Native consumption owns all proof, account,
// origin, command, preauth/browser and one-time-consumption checks.
//
// The original final response is returned unread, including denials, MFA
// challenges and redirects. A nil error means only that the dialog completed,
// not authentication or commitment. Assert its native result before ordinary
// NewSessionFixture adoption. The response Request retains proof/body custody
// and must never be logged. Preserve original commands and key after failure.
//
// Earlier context deadlines win; all IO and final body reads share the password
// helper's eight-second maximum, and mail waiting has a five-second maximum.
// The caller owns prompt body closure and server-resource cleanup. Test cleanup
// closes the final body, cancels remaining IO and closes only cloned idle
// connections, not the original browser jar or caller-owned mailbox/server state.
// Errors contain fixed stage text or context errors, never private HTTP,
// recipient, command, key, proof, URL, path or transport details.
func IdentitytestMagicLinkLogin(owner testing.TB, ctx context.Context, req MagicLinkLoginRequest) (*http.Response, error) {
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
	origin, endpoint, transport, err := validateMagicLinkLogin(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	previous, err := scanMagicLinkLoginMail(ctx, req.Capture.state, req.Recipient, endpoint)
	if err != nil {
		cancel()
		return nil, err
	}
	if previous.token != "" {
		cancel()
		return nil, identity.ConflictError{}
	}
	flow, err := magicLinkLoginPreauth(ctx, client, origin)
	if err != nil {
		cancel()
		return nil, err
	}
	if err := requestMagicLinkLogin(ctx, client, origin, req, flow); err != nil {
		cancel()
		return nil, err
	}
	proof, err := waitMagicLinkLoginMail(ctx, req.Capture.state, req.Recipient, endpoint)
	if err != nil {
		cancel()
		return nil, err
	}
	token, err := proof.Token()
	if err != nil {
		cancel()
		return nil, err
	}
	body, err := json.Marshal(magicLinkLoginConsumeBody{req.ConsumeCommandID, flow, token, req.CallbackURL})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		cancel()
		return nil, identity.InvalidInputError{Field: "login"}
	}
	// http/magiclink's consuming body command owns replay identity; only the
	// initiation endpoint accepts Idempotency-Key (http/magiclink/README.md).
	response, err := loginPost(ctx, client, origin, "/v1/magic-link/consume", body, "")
	if err != nil {
		cancel()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}

func validateMagicLinkLogin(req MagicLinkLoginRequest) (*url.URL, *url.URL, *http.Transport, error) {
	invalid := identity.InvalidInputError{Field: "login"}
	if req.Capture.state == nil || len(req.Recipient) < 1 || len(req.Recipient) > 1024 || req.RequestCommandID == req.ConsumeCommandID {
		return nil, nil, nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, nil, nil, invalid
	}
	if _, err := identity.ParseCommandID(string(req.RequestCommandID)); err != nil {
		return nil, nil, nil, invalid
	}
	if _, err := identity.ParseCommandID(string(req.ConsumeCommandID)); err != nil {
		return nil, nil, nil, invalid
	}
	origin, transport, err := validateLoginClient(req.Client, req.Origin)
	if err != nil {
		return nil, nil, nil, err
	}
	callback, err := canonicalVerificationCallback(req.CallbackURL)
	if err != nil || callback.Host != origin.Host || len(req.CallbackURL) > 2048 {
		return nil, nil, nil, invalid
	}
	endpoint, err := canonicalVerificationCallback(req.DeliveryEndpointURL)
	// Native magiclink/postgres/request_delivery.go limits the complete link
	// to 2048 bytes; http/magiclink requires a proof of at least 32 bytes.
	if err != nil || endpoint.Host != origin.Host || len(req.DeliveryEndpointURL)+len("#token=")+32 > 2048 {
		return nil, nil, nil, invalid
	}
	body, err := json.Marshal(magicLinkLoginRequestBody{CommandID: req.RequestCommandID, Email: req.Recipient, Intent: "signin-only", CallbackURL: req.CallbackURL})
	// A canonical native preauth adds exactly 22 unescaped bytes (identity/id.go).
	if err != nil || len(body)+22 > maximumPasswordLoginBytes {
		return nil, nil, nil, invalid
	}
	return origin, endpoint, transport, nil
}

func magicLinkLoginPreauth(ctx context.Context, client *http.Client, origin *url.URL) (identity.PreAuthTransactionID, error) {
	response, err := loginPost(ctx, client, origin, "/v1/session/preauth-issue", []byte(`{"method":"magic-link"}`), "")
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", errors.New("identitytest: magic-link preauth denied")
	}
	body, err := readVerifiedUserBody(ctx, response)
	if err != nil {
		return "", err
	}
	var flow struct {
		Issued        bool   `json:"issued"`
		FlowID        string `json:"flowID"`
		CommitOutcome string `json:"commitOutcome"`
		Error         string `json:"error"`
	}
	invalid := errors.New("identitytest: magic-link preauth invalid")
	if len(body) > maximumPasswordLoginBytes || json.Unmarshal(body, &flow) != nil || !flow.Issued || flow.CommitOutcome != "committed" || flow.Error != "" {
		return "", invalid
	}
	id, err := identity.ParsePreAuthTransactionID(flow.FlowID)
	if err != nil {
		return "", invalid
	}
	return id, nil
}

func requestMagicLinkLogin(ctx context.Context, client *http.Client, origin *url.URL, req MagicLinkLoginRequest, flow identity.PreAuthTransactionID) error {
	body, err := json.Marshal(magicLinkLoginRequestBody{req.RequestCommandID, req.Recipient, "signin-only", req.CallbackURL, flow})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return identity.InvalidInputError{Field: "login"}
	}
	response, err := loginPost(ctx, client, origin, "/v1/magic-link/request", body, req.RequestKey)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("identitytest: magic-link request denied")
	}
	body, err = readVerifiedUserBody(ctx, response)
	if err != nil {
		return err
	}
	var accepted struct {
		Accepted      bool               `json:"accepted"`
		CommandID     identity.CommandID `json:"commandID"`
		CommitOutcome string             `json:"commitOutcome"`
		Error         string             `json:"error"`
	}
	invalid := errors.New("identitytest: magic-link request invalid")
	if len(body) > maximumPasswordLoginBytes || json.Unmarshal(body, &accepted) != nil || !accepted.Accepted || accepted.CommitOutcome != "committed" || accepted.Error != "" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("X-MFA-Token") != "" {
		return invalid
	}
	// RequestResponse returns the original journal command for a known native
	// result, not necessarily the caller's attempt (http/magiclink/request.go).
	if _, err := identity.ParseCommandID(string(accepted.CommandID)); err != nil {
		return invalid
	}
	return nil
}

func scanMagicLinkLoginMail(ctx context.Context, state *verificationMailState, recipient string, endpoint *url.URL) (CapturedVerification, error) {
	if err := state.check(ctx); err != nil {
		return CapturedVerification{}, err
	}
	signup := *endpoint
	signup.Path = "/email/confirm"
	var candidate CapturedVerification
	err := state.scanMessages(ctx, recipient, func(message capturedMailMessage) error {
		if baselineSigninCode(message) {
			return nil
		}
		if message.Subject != "" {
			return identity.ConflictError{}
		}
		if _, err := verificationToken(message.Body, &signup); err == nil {
			return nil
		}
		token, err := magicLinkLoginToken(message.Body, endpoint)
		if err != nil || candidate.token != "" {
			return identity.ConflictError{}
		}
		candidate = CapturedVerification{state: state, token: token, validUntil: message.ValidUntil}
		return nil
	})
	if err != nil {
		return CapturedVerification{}, err
	}
	return candidate, nil
}

func magicLinkLoginToken(body string, endpoint *url.URL) (string, error) {
	// Reference's native template renders only RequestDeliveryConfig's link:
	// exact configured endpoint, no query, and the unchanged #token= proof.
	token, exactPrefix := strings.CutPrefix(body, endpoint.String()+"#token=")
	if !exactPrefix || len(body) > 2048 || len(token) < 32 || strings.ContainsAny(token, "&# \t\r\n") {
		return "", identity.ConflictError{}
	}
	link, err := url.Parse(body)
	if err != nil || link.RawQuery != "" || link.ForceQuery || link.Fragment != "token="+token || link.String() != body {
		return "", identity.ConflictError{}
	}
	return token, nil
}

func waitMagicLinkLoginMail(ctx context.Context, state *verificationMailState, recipient string, endpoint *url.URL) (CapturedVerification, error) {
	bounded, cancel := context.WithTimeout(ctx, maximumVerificationWait)
	defer cancel()
	ticker := time.NewTicker(verificationPollInterval)
	defer ticker.Stop()
	for {
		candidate, err := scanMagicLinkLoginMail(bounded, state, recipient, endpoint)
		if err != nil {
			return CapturedVerification{}, err
		}
		if candidate.token != "" {
			if err := state.check(bounded); err != nil {
				return CapturedVerification{}, err
			}
			if _, err := candidate.Token(); err != nil {
				return CapturedVerification{}, err
			}
			return candidate, nil
		}
		select {
		case <-bounded.Done():
			return CapturedVerification{}, bounded.Err()
		case <-state.done:
			return CapturedVerification{}, identity.ConflictError{}
		case <-ticker.C:
		}
	}
}
