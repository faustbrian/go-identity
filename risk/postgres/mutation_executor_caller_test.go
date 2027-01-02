package postgres

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

// An executor caller's string-set attribute holds at most 64 items of at
// most 4096 valid UTF-8 bytes each; one past either bound is refused.
func TestBoundedExecutorCallerShapeSetBounds(t *testing.T) {
	caller := func(items []string) authorization.DecisionContext {
		return authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{
			Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "phone-service"}, Tenant: "tenant", Action: "identity.risk.evaluate",
			Resource:   authorization.Resource{Type: "identity.user", ID: "subject"},
			Attributes: authorization.Attributes{"scopes": authorization.StringSetValue(items)},
		}}
	}
	items := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = "scope-" + strconv.Itoa(i)
		}
		return out
	}
	for name, tc := range map[string]struct {
		items []string
		ok    bool
	}{
		"64 items":              {items(64), true},
		"65 items":              {items(65), false},
		"a 4096-byte item":      {[]string{strings.Repeat("a", 4096)}, true},
		"a 4097-byte item":      {[]string{strings.Repeat("a", 4097)}, false},
		"an invalid UTF-8 item": {[]string{"\xff"}, false},
	} {
		dc := caller(tc.items)
		if dc.Validate() != nil {
			t.Fatal("the caller is not otherwise valid", name)
		}
		if got := boundedExecutorCallerShape(dc); got != tc.ok {
			t.Fatal("the executor caller shape", name, got)
		}
	}
}

// An executor caller holds at most 32 groups and 128 attributes per map,
// only user, API key or service-account subjects, attribute names that are
// executor identifiers with present values, and string values of at most
// 4096 valid UTF-8 bytes; one past each bound is refused alone.
func TestBoundedExecutorCallerShapeRefusesEachOversizedPart(t *testing.T) {
	base := func() authorization.DecisionContext {
		return authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{
			Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "phone-service"}, Tenant: "tenant", Action: "identity.risk.evaluate",
			Resource: authorization.Resource{Type: "identity.user", ID: "subject"},
		}}
	}
	groups := func(n int) []authorization.SubjectID {
		out := make([]authorization.SubjectID, n)
		for i := range out {
			out[i] = authorization.SubjectID("group-" + strconv.Itoa(i))
		}
		return out
	}
	attributes := func(n int) authorization.Attributes {
		out := make(authorization.Attributes, n)
		for i := range n {
			out[authorization.AttributeName("a-"+strconv.Itoa(i))] = authorization.StringValue("v")
		}
		return out
	}
	for name, tc := range map[string]struct {
		change func(*authorization.DecisionContext)
		ok     bool
	}{
		"a service account": {func(*authorization.DecisionContext) {}, true},
		"a user":            {func(dc *authorization.DecisionContext) { dc.Request.Subject.Kind = authorization.SubjectUser }, true},
		"an API key":        {func(dc *authorization.DecisionContext) { dc.Request.Subject.Kind = authorization.SubjectAPIKey }, true},
		"32 groups":         {func(dc *authorization.DecisionContext) { dc.Request.Subject.Groups = groups(32) }, true},
		"33 groups":         {func(dc *authorization.DecisionContext) { dc.Request.Subject.Groups = groups(33) }, false},
		"128 attributes":    {func(dc *authorization.DecisionContext) { dc.Request.Attributes = attributes(128) }, true},
		"129 attributes":    {func(dc *authorization.DecisionContext) { dc.Request.Attributes = attributes(129) }, false},
		"a non-identifier name": {func(dc *authorization.DecisionContext) {
			dc.Request.Attributes = authorization.Attributes{"bad name": authorization.StringValue("v")}
		}, false},
		"a missing value": {func(dc *authorization.DecisionContext) { dc.Request.Attributes = authorization.Attributes{"scope": {}} }, false},
		"a 4096-byte string": {func(dc *authorization.DecisionContext) {
			dc.Request.Attributes = authorization.Attributes{"scope": authorization.StringValue(strings.Repeat("a", 4096))}
		}, true},
		"a 4097-byte string": {func(dc *authorization.DecisionContext) {
			dc.Request.Attributes = authorization.Attributes{"scope": authorization.StringValue(strings.Repeat("a", 4097))}
		}, false},
		"an invalid UTF-8 string": {func(dc *authorization.DecisionContext) {
			dc.Request.Attributes = authorization.Attributes{"scope": authorization.StringValue("\xff")}
		}, false},
		"a boolean value": {func(dc *authorization.DecisionContext) {
			dc.Request.Attributes = authorization.Attributes{"scope": authorization.BoolValue(true)}
		}, true},
	} {
		dc := base()
		tc.change(&dc)
		if err := dc.Validate(); err != nil {
			t.Fatal("the caller is not otherwise valid", name, err)
		}
		if got := boundedExecutorCallerShape(dc); got != tc.ok {
			t.Fatal("the executor caller shape", name, got, dc.Validate())
		}
	}
	invalid := base()
	invalid.PolicyRevision = 0
	if invalid.Validate() == nil || boundedExecutorCallerShape(invalid) {
		t.Fatal("an invalid decision context was accepted")
	}
}

// Email change counters are prepared only for the managed email change
// confirmation with a capability; a non-feature command, another
// operation and a missing capability are refused alone.
func TestPrepareEmailChangeCommandCountersRefusesEachInvalidInput(t *testing.T) {
	r, err := NewRepository(protectedConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	op := identity.FeatureOperation{Owner: "identity/email", OperationID: "identity.email.change-confirm", SchemaID: "identity.email.change-confirm.managed-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	s, _ := protectedCommand(t, "tenant").Feature()
	s.Operation = op
	s.Binding.OperationID, s.Binding.SchemaID = op.OperationID, op.SchemaID
	email, err := identity.NewFeatureCommand(s)
	if err != nil {
		t.Fatal(err)
	}
	subject := risk.Subject{User: "subject", Network: "2001:db8::1"}
	at := time.Now().UTC().Truncate(time.Microsecond)
	if _, _, err := r.PrepareEmailChangeCommandCounters(email, subject, "capability", at); err != nil {
		t.Fatal("a managed email change confirmation was refused", err)
	}
	for name, prepare := range map[string]func() error{
		"a non-feature command": func() error {
			_, _, err := r.PrepareEmailChangeCommandCounters(identity.Command{}, subject, "capability", at)
			return err
		},
		"another operation": func() error {
			_, _, err := r.PrepareEmailChangeCommandCounters(protectedCommand(t, "tenant"), subject, "capability", at)
			return err
		},
		"the email operation under another schema": func() error {
			other := s
			other.Operation.SchemaID = "identity.email.change-confirm.other-v1"
			other.Binding.SchemaID = other.Operation.SchemaID
			c, err := identity.NewFeatureCommand(other)
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = r.PrepareEmailChangeCommandCounters(c, subject, "capability", at)
			return err
		},
		"a missing capability": func() error {
			_, _, err := r.PrepareEmailChangeCommandCounters(email, subject, "", at)
			return err
		},
	} {
		if err := prepare(); !errors.Is(err, risk.ErrInvalidCounterCommand) {
			t.Fatal("email change counters were prepared for", name, err)
		}
	}
}

// An MFA counter charge belongs to its Work's completion only when its user
// is the completion's user and its capability is both the child capability
// and the completion; each mismatch is refused alone.
func TestMFACompletionCounterScopeRefusesEachMismatch(t *testing.T) {
	child := identitypostgres.CapabilityPlan{CapabilityID: "AQEBAQEBAQEBAQEBAQEBAQ"}
	completion := identitypostgres.MFACompletionPlan{ID: "AQEBAQEBAQEBAQEBAQEBAQ", UserID: "subject"}
	if !mfaCompletionCounterScope("subject", "AQEBAQEBAQEBAQEBAQEBAQ", child, completion) {
		t.Fatal("the charge's own completion was refused")
	}
	otherChild := child
	otherChild.CapabilityID = "AgICAgICAgICAgICAgICAg"
	otherCompletion := completion
	otherCompletion.ID = "AgICAgICAgICAgICAgICAg"
	for name, ok := range map[string]bool{
		"another user":                  mfaCompletionCounterScope("other", "AQEBAQEBAQEBAQEBAQEBAQ", child, completion),
		"another charged capability":    mfaCompletionCounterScope("subject", "AgICAgICAgICAgICAgICAg", child, completion),
		"a child of another capability": mfaCompletionCounterScope("subject", "AQEBAQEBAQEBAQEBAQEBAQ", otherChild, completion),
		"another completion":            mfaCompletionCounterScope("subject", "AQEBAQEBAQEBAQEBAQEBAQ", child, otherCompletion),
	} {
		if ok {
			t.Fatal("an MFA counter charge matched", name)
		}
	}
}
