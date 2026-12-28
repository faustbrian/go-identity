package magiclink_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/magiclink"
)

// Each typed refusal keeps its stable redacted text and the native class
// callers that predate it still match.
func TestTypedRefusalsKeepStableTextAndNativeClass(t *testing.T) {
	for _, tc := range []struct {
		err       error
		text      string
		forbidden bool
		invalid   string
	}{
		{magiclink.RiskDeniedError{}, "magiclink: risk denied", true, ""},
		{magiclink.FlowRefusedError{}, "magiclink: request flow refused", true, ""},
		{magiclink.SignupDisabledError{}, "magiclink: signup disabled", false, "magiclink_signup_disabled"},
		{magiclink.SupersededError{}, "magiclink: link superseded", false, ""},
		{magiclink.ExpiredError{}, "magiclink: link expired", false, ""},
	} {
		t.Run(tc.text, func(t *testing.T) {
			if tc.err.Error() != tc.text {
				t.Fatalf("text = %q, want %q", tc.err.Error(), tc.text)
			}
			if errors.As(tc.err, new(identity.ForbiddenError)) != tc.forbidden {
				t.Fatal("forbidden class changed", tc.forbidden)
			}
			var invalid identity.InvalidInputError
			if got := errors.As(tc.err, &invalid); got != (tc.invalid != "") || got && invalid.Field != tc.invalid {
				t.Fatal("invalid-input class changed", invalid.Field)
			}
		})
	}
}

// Inspection errors carry only their closed classification.
func TestInspectionErrorTextIsClosed(t *testing.T) {
	for code, text := range map[magiclink.InspectionCode]string{
		magiclink.InspectionInvalid:     "magiclink: invalid inspection",
		magiclink.InspectionDenied:      "magiclink: inspection denied",
		magiclink.InspectionExpired:     "magiclink: link expired",
		magiclink.InspectionUnavailable: "magiclink: inspection unavailable",
		magiclink.InspectionCode(250):   "magiclink: inspection unavailable",
	} {
		if got := (magiclink.InspectionError{Code: code}).Error(); got != text {
			t.Fatalf("code %d text = %q, want %q", code, got, text)
		}
	}
}

type redacted interface {
	json.Marshaler
	MarshalText() ([]byte, error)
}

// Values that hold proofs, browser scope or composition never leave through
// fmt, JSON, text or slog, whatever they contain.
func TestSensitiveValuesRedactEveryChannel(t *testing.T) {
	_, _, inspection, _ := inspectionFixture(t)
	request := requestInput(t)
	consume := magiclink.ConsumeRequest{TenantID: request.TenantID, CommandID: request.CommandID, Callback: request.Callback, PreAuthID: request.PreAuthID, Origin: request.Origin, Network: request.Network, Device: request.Device}
	challenge := magiclink.MFAChallengeResult{ID: request.CommandID, Method: "totp", ExpiresAt: time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)}
	for _, tc := range []struct {
		name    string
		value   redacted
		text    string
		marshal error
		log     bool
	}{
		{"consume request", consume, "magiclink.ConsumeRequest(redacted)", identity.InvalidInputError{Field: "magiclink_serialization"}, true},
		{"consume result", magiclink.ConsumeResult{Challenge: challenge}, "magiclink.ConsumeResult(redacted)", identity.InvalidInputError{Field: "magiclink_serialization"}, true},
		{"challenge", challenge, "magiclink.MFAChallengeResult(redacted)", identity.ForbiddenError{}, true},
		{"request", request, "magiclink.RequestRequest(redacted)", identity.InvalidInputError{Field: "magiclink_serialization"}, true},
		{"inspection config", inspection, "magiclink.InspectionConfig(redacted)", magiclink.InspectionError{Code: magiclink.InspectionInvalid}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
				if got := fmt.Sprintf(verb, tc.value); got != tc.text {
					t.Fatalf("%s = %q, want %q", verb, got, tc.text)
				}
			}
			if out, err := tc.value.MarshalJSON(); out != nil || !errors.Is(err, tc.marshal) {
				t.Fatal("JSON export not denied", err)
			}
			if out, err := json.Marshal(tc.value); out != nil || err == nil {
				t.Fatal("encoding/json exported the value")
			}
			if out, err := tc.value.MarshalText(); out != nil || !errors.Is(err, tc.marshal) {
				t.Fatal("text export not denied", err)
			}
			if !tc.log {
				return
			}
			var buffer bytes.Buffer
			slog.New(slog.NewTextHandler(&buffer, nil)).Info("diagnostic", "value", tc.value)
			if !strings.Contains(buffer.String(), tc.text) || strings.Contains(buffer.String(), "example.test") || strings.Contains(buffer.String(), string(request.CommandID)) {
				t.Fatal("structured log disclosed the value", buffer.String())
			}
		})
	}
}

// A request acknowledgement needs a parseable command, a known outcome and
// acceptance exactly when committed.
func TestRequestResultCouplesOutcomeAndAcceptance(t *testing.T) {
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, outcome := range []identity.CommitOutcome{identity.CommitOutcomeNotCommitted, identity.CommitOutcomeUnknown, identity.CommitOutcomeConflict, identity.CommitOutcomeInProgress} {
		if err := (magiclink.RequestResult{CommandID: id, Outcome: outcome}).Validate(); err != nil {
			t.Fatal("valid unaccepted outcome refused", outcome, err)
		}
		if err := (magiclink.RequestResult{CommandID: id, Outcome: outcome, Accepted: true}).Validate(); !errors.Is(err, identity.InvalidInputError{Field: "magiclink_result"}) {
			t.Fatal("acceptance without commitment admitted", outcome, err)
		}
	}
	if err := (magiclink.RequestResult{CommandID: id, Outcome: identity.CommitOutcomeCommitted, Accepted: true}).Validate(); err != nil {
		t.Fatal("committed acceptance refused", err)
	}
	for name, r := range map[string]magiclink.RequestResult{
		"committed unaccepted": {CommandID: id, Outcome: identity.CommitOutcomeCommitted},
		"invalid outcome":      {CommandID: id, Outcome: identity.CommitOutcomeInvalid},
		"unknown outcome":      {CommandID: id, Outcome: identity.CommitOutcome(99)},
		"malformed command":    {CommandID: "not-a-command", Outcome: identity.CommitOutcomeUnknown},
	} {
		if err := r.Validate(); !errors.Is(err, identity.InvalidInputError{Field: "magiclink_result"}) {
			t.Fatal("malformed acknowledgement admitted", name, err)
		}
	}
}

// Both inputs refuse a caller subject kind outside users, API keys and
// service accounts, and an origin with a path or query.
func TestRequestInputsRefuseCallerKindAndOriginShape(t *testing.T) {
	request := requestInput(t)
	if err := request.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*magiclink.RequestRequest){
		"anonymous subject": func(r *magiclink.RequestRequest) {
			r.Caller.Request.Subject.Kind = authorization.SubjectKind("anonymous")
		},
		"origin path":  func(r *magiclink.RequestRequest) { r.Origin += "/path" },
		"origin query": func(r *magiclink.RequestRequest) { r.Origin += "?q=1" },
	} {
		bad := request
		bad.Caller = request.Caller.Clone()
		change(&bad)
		if err := bad.Validate(); !errors.Is(err, identity.InvalidInputError{Field: "magiclink_request"}) {
			t.Fatal("malformed request input admitted", name, err)
		}
	}
}

// A signup-if-allowed link inspects as that intent, distinct from signin.
func TestInspectionReportsSignupIntent(t *testing.T) {
	s, p, c, _ := inspectionFixture(t)
	p.Caveats = map[string]string{"magiclink.identifier": p.Caveats["magiclink.identifier"], "magiclink.callback": p.Caveats["magiclink.callback"], "magiclink.intent": "signup-if-allowed"}
	proof, _, err := s.Issue(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	inspector, err := magiclink.NewInspector(c)
	if err != nil {
		t.Fatal(err)
	}
	out, err := inspector.Inspect(context.Background(), magiclink.InspectionRequest{Token: proof, Callback: p.Caveats["magiclink.callback"]})
	if err != nil || !out.SignatureValid || out.Intent != magiclink.SignupIfAllowed {
		t.Fatal("signup intent not reported", out.Intent, err)
	}
}

// A consume input refuses a caller kind outside users, API keys and service
// accounts, an origin with a path or query, and malformed command or flow IDs.
func TestConsumeInputRefusesCallerKindOriginAndIDs(t *testing.T) {
	s, p, _, _ := inspectionFixture(t)
	proof, _, err := s.Issue(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	request := requestInput(t)
	request.Caller.Request.Action = "identity.magic-link.consume"
	valid := magiclink.ConsumeRequest{TenantID: request.TenantID, CommandID: request.CommandID, Token: proof, Callback: request.Callback, PreAuthID: request.PreAuthID, Cookie: request.Cookie, Caller: request.Caller, Origin: request.Origin, Network: request.Network, Device: request.Device}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*magiclink.ConsumeRequest){
		"anonymous subject": func(r *magiclink.ConsumeRequest) {
			r.Caller.Request.Subject.Kind = authorization.SubjectKind("anonymous")
		},
		"origin path":  func(r *magiclink.ConsumeRequest) { r.Origin += "/path" },
		"origin query": func(r *magiclink.ConsumeRequest) { r.Origin += "?q=1" },
		"command":      func(r *magiclink.ConsumeRequest) { r.CommandID = "not-a-command" },
		"flow":         func(r *magiclink.ConsumeRequest) { r.PreAuthID = "not-a-flow" },
	} {
		bad := valid
		bad.Caller = valid.Caller.Clone()
		change(&bad)
		if err := bad.Validate(); !errors.Is(err, identity.InvalidInputError{Field: "magiclink_consume"}) {
			t.Fatal("malformed consume input admitted", name, err)
		}
	}
}
