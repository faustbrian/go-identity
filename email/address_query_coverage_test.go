package email_test

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	email "github.com/faustbrian/go-identity/email"
)

// scriptedClock returns the fixed query time and lets a test replace the
// reading at one call: a panic, or a zero instant.
type scriptedClock struct {
	calls   atomic.Int32
	panicAt int32
	zeroAt  int32
}

func (c *scriptedClock) Now() time.Time {
	n := c.calls.Add(1)
	if n == c.panicAt {
		panic("clock")
	}
	if n == c.zeroAt {
		return time.Time{}
	}
	return (addressQueryClock{}).Now()
}

// recordingAuthorizer allows and records every decided request.
type recordingAuthorizer struct {
	requests []authorization.Request
	decide   func(context.Context) (authorization.Decision, error)
}

func (a *recordingAuthorizer) Decide(ctx context.Context, request authorization.Request) (authorization.Decision, error) {
	a.requests = append(a.requests, request)
	if a.decide != nil {
		return a.decide(ctx)
	}
	return authorization.Decision{Outcome: authorization.Allow, Revision: 1}, nil
}

type addressCoverageFixture struct {
	repo       *addressQueryRepo
	authorizer *recordingAuthorizer
	clock      *scriptedClock
	config     identity.UserQueryConfig
	redact     identity.RedactFunc
	auth       authorization.Service
}

func newAddressCoverageFixture(t *testing.T) *addressCoverageFixture {
	t.Helper()
	_, repo, _, _ := addressQueryFixture(t)
	f := &addressCoverageFixture{repo: repo, authorizer: &recordingAuthorizer{}, clock: &scriptedClock{}}
	auth, err := authorization.NewDecisionService(f.authorizer)
	if err != nil {
		t.Fatal(err)
	}
	f.auth = auth
	f.redact = func(_ context.Context, in identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
		return identity.RedactionPolicyDecision{VisibleFields: in.Fields, PolicyID: "email-read", PolicyVersion: 1, Reason: "address-visible"}, nil
	}
	f.config = identity.UserQueryConfig{
		Clock: f.clock, MaximumDuration: time.Second, PolicyID: "email-read", PolicyVersion: 1,
		RedactionReasons:        []identity.PolicyReason{"address-visible"},
		ValidateCanonicalUserID: func(context.Context, identity.UserID) error { return nil },
	}
	return f
}

func (f *addressCoverageFixture) service(t *testing.T, sink audit.Sink) *email.AddressQueryService {
	t.Helper()
	if sink == nil {
		s, err := email.NewAddressQueryService(f.repo, f.auth, f.redact, f.config)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s, err := email.NewAuditedAddressQueryService(f.repo, f.auth, f.redact, f.config, email.AdministrativeReadAuditConfig{Sink: sink, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func addressCoverageCaller(subject authorization.SubjectID, kind authorization.SubjectKind, action authorization.Action) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{
		Tenant: "tenant", Action: action, Subject: authorization.Subject{Kind: kind, ID: subject},
		Resource: authorization.Resource{Type: "identity.user", ID: "owner"},
	}}
}

// valueRepository is an identifier repository held by value, so the nil
// dependency check must accept it rather than treat it as nil.
type valueRepository struct{ repo *addressQueryRepo }

func (r valueRepository) GetIdentifierState(ctx context.Context, q identity.IdentifierQuery) (identity.IdentifierState, error) {
	return r.repo.GetIdentifierState(ctx, q)
}

func TestAddressQueryConstructorsRefuseConfiguration(t *testing.T) {
	t.Parallel()
	f := newAddressCoverageFixture(t)
	valid := f.config
	for name, change := range map[string]func(*identity.UserQueryConfig){
		"no clock":         func(c *identity.UserQueryConfig) { c.Clock = nil },
		"no validator":     func(c *identity.UserQueryConfig) { c.ValidateCanonicalUserID = nil },
		"zero duration":    func(c *identity.UserQueryConfig) { c.MaximumDuration = 0 },
		"over a minute":    func(c *identity.UserQueryConfig) { c.MaximumDuration = time.Minute + time.Nanosecond },
		"bad policy":       func(c *identity.UserQueryConfig) { c.PolicyID = "bad policy" },
		"zero version":     func(c *identity.UserQueryConfig) { c.PolicyVersion = 0 },
		"no reasons":       func(c *identity.UserQueryConfig) { c.RedactionReasons = nil },
		"too many reasons": func(c *identity.UserQueryConfig) { c.RedactionReasons = make([]identity.PolicyReason, 33) },
		"long reason": func(c *identity.UserQueryConfig) {
			c.RedactionReasons = []identity.PolicyReason{identity.PolicyReason(strings.Repeat("r", 65))}
		},
		"malformed reason":  func(c *identity.UserQueryConfig) { c.RedactionReasons = []identity.PolicyReason{"bad reason"} },
		"duplicate reasons": func(c *identity.UserQueryConfig) { c.RedactionReasons = []identity.PolicyReason{"a", "b", "a"} },
	} {
		config := valid
		change(&config)
		var invalid identity.InvalidInputError
		if _, err := email.NewAddressQueryService(f.repo, f.auth, f.redact, config); !errors.As(err, &invalid) || invalid.Field != "email_query_configuration" {
			t.Errorf("%s: configuration accepted: %v", name, err)
		}
		if _, err := email.NewAuditedAddressQueryService(f.repo, f.auth, f.redact, config, email.AdministrativeReadAuditConfig{Sink: &addressAuditSink{}, MaximumDuration: time.Second}); !errors.As(err, &invalid) || invalid.Field != "email_query_configuration" {
			t.Errorf("%s: audited configuration accepted: %v", name, err)
		}
	}
	var typedNil *addressQueryRepo
	if _, err := email.NewAddressQueryService(typedNil, f.auth, f.redact, valid); err == nil {
		t.Error("a typed-nil repository was accepted")
	}
	if _, err := email.NewAddressQueryService(f.repo, f.auth, nil, valid); err == nil {
		t.Error("a nil redaction policy was accepted")
	}
	if _, err := email.NewAddressQueryService(valueRepository{f.repo}, f.auth, f.redact, valid); err != nil {
		t.Error("a repository held by value was refused", err)
	}
	var typedNilSink *addressAuditSink
	for name, auditing := range map[string]email.AdministrativeReadAuditConfig{
		"no sink":           {MaximumDuration: time.Second},
		"typed-nil sink":    {Sink: typedNilSink, MaximumDuration: time.Second},
		"zero audit budget": {Sink: &addressAuditSink{}},
		"over query budget": {Sink: &addressAuditSink{}, MaximumDuration: valid.MaximumDuration + time.Nanosecond},
	} {
		var invalid identity.InvalidInputError
		if _, err := email.NewAuditedAddressQueryService(f.repo, f.auth, f.redact, valid, auditing); !errors.As(err, &invalid) || invalid.Field != "email_query_audit" {
			t.Errorf("%s: audit accepted: %v", name, err)
		}
	}
}

func TestAddressQueriesRefuseNilServiceAndContext(t *testing.T) {
	t.Parallel()
	var absent context.Context
	var none *email.AddressQueryService
	f := newAddressCoverageFixture(t)
	s := f.service(t, nil)
	get := email.AddressGetRequest{TenantID: "tenant", AddressID: "a", Caller: addressCoverageCaller("owner", authorization.SubjectUser, "identity.email.address-get")}
	list := email.AddressListRequest{TenantID: "tenant", Caller: addressCoverageCaller("owner", authorization.SubjectUser, "identity.email.address-list")}
	for name, call := range map[string]func() error{
		"nil service get":  func() error { out, err := none.AddressGet(t.Context(), get); return zeroGet(t, out, err) },
		"nil context get":  func() error { out, err := s.AddressGet(absent, get); return zeroGet(t, out, err) },
		"nil service list": func() error { out, err := none.AddressList(t.Context(), list); return zeroList(t, out, err) },
		"nil context list": func() error { out, err := s.AddressList(absent, list); return zeroList(t, out, err) },
	} {
		var invalid identity.InvalidInputError
		if err := call(); !errors.As(err, &invalid) || invalid.Field != "email_query" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if none.AdministrativeQueriesConfigured() {
		t.Error("a nil service reported administrative queries")
	}
}

func TestAddressQueryReadRefusesScopeAndClock(t *testing.T) {
	t.Parallel()
	get := func(f *addressCoverageFixture, ctx context.Context, caller authorization.DecisionContext, target identity.UserID) (email.AddressGetResult, error) {
		return f.service(t, nil).AddressGet(ctx, email.AddressGetRequest{TenantID: "tenant", TargetSubjectID: target, AddressID: "a", Caller: caller})
	}
	owner := addressCoverageCaller("owner", authorization.SubjectUser, "identity.email.address-get")
	t.Run("service caller needs an explicit target", func(t *testing.T) {
		f := newAddressCoverageFixture(t)
		caller := addressCoverageCaller("worker", authorization.SubjectServiceAccount, "identity.email.address-get")
		var forbidden identity.ForbiddenError
		if out, err := get(f, t.Context(), caller, ""); !errors.As(err, &forbidden) || out != (email.AddressGetResult{}) || f.repo.reads != 0 {
			t.Fatal("an implicit service target was read", err)
		}
	})
	t.Run("canonical user refusal", func(t *testing.T) {
		f := newAddressCoverageFixture(t)
		f.config.ValidateCanonicalUserID = func(context.Context, identity.UserID) error { return errors.New("not canonical") }
		var forbidden identity.ForbiddenError
		if out, err := get(f, t.Context(), owner, ""); !errors.As(err, &forbidden) || f.repo.reads != 0 || out != (email.AddressGetResult{}) {
			t.Fatal("a non-canonical target was read", err)
		}
	})
	t.Run("canonical check cancelled", func(t *testing.T) {
		f := newAddressCoverageFixture(t)
		ctx, cancel := context.WithCancel(t.Context())
		f.config.ValidateCanonicalUserID = func(context.Context, identity.UserID) error { cancel(); return errors.New("late") }
		var cancelled identity.CancelledError
		if out, err := get(f, ctx, owner, ""); !errors.As(err, &cancelled) || f.repo.reads != 0 || out != (email.AddressGetResult{}) {
			t.Fatal("a cancelled canonical check was not reported as cancelled", err)
		}
	})
	t.Run("cancelled after the canonical check", func(t *testing.T) {
		// The canonical check admits the target, but the caller cancels
		// while it runs: the pre-read decision never starts.
		f := newAddressCoverageFixture(t)
		ctx, cancel := context.WithCancel(t.Context())
		f.config.ValidateCanonicalUserID = func(context.Context, identity.UserID) error { cancel(); return nil }
		var cancelled identity.CancelledError
		if out, err := get(f, ctx, owner, ""); !errors.As(err, &cancelled) || out != (email.AddressGetResult{}) || f.repo.reads != 0 || len(f.authorizer.requests) != 0 {
			t.Fatal("a cancelled read reached the authorizer", err, len(f.authorizer.requests))
		}
	})
	t.Run("zero clock", func(t *testing.T) {
		f := newAddressCoverageFixture(t)
		f.clock.zeroAt = 1
		var unavailable identity.UnavailableError
		if out, err := get(f, t.Context(), owner, ""); !errors.As(err, &unavailable) || f.repo.reads != 0 || len(f.authorizer.requests) != 0 || out != (email.AddressGetResult{}) {
			t.Fatal("a zero clock admitted a read", err)
		}
	})
	t.Run("spoofed identity attributes are dropped", func(t *testing.T) {
		f := newAddressCoverageFixture(t)
		caller := owner.Clone()
		caller.Request.Resource.Attributes = authorization.Attributes{
			"identity.user.version": authorization.StringValue("spoofed"),
			"tenant.custom":         authorization.StringValue("kept"),
		}
		if _, err := get(f, t.Context(), caller, ""); err != nil {
			t.Fatal(err)
		}
		first := f.authorizer.requests[0].Resource.Attributes
		if first["identity.user.version"].Kind() != authorization.ValueMissing || !first["tenant.custom"].Equal(authorization.StringValue("kept")) {
			t.Fatal("caller-supplied identity attributes reached the pre-read decision", first)
		}
	})
}

func TestAddressQueryAuthorizationHonoursCancellation(t *testing.T) {
	t.Parallel()
	owner := addressCoverageCaller("owner", authorization.SubjectUser, "identity.email.address-get")
	t.Run("cancelled during the decision", func(t *testing.T) {
		f := newAddressCoverageFixture(t)
		ctx, cancel := context.WithCancel(t.Context())
		f.authorizer.decide = func(context.Context) (authorization.Decision, error) {
			cancel()
			return authorization.Decision{Outcome: authorization.Allow, Revision: 1}, nil
		}
		var cancelled identity.CancelledError
		if out, err := f.service(t, nil).AddressGet(ctx, email.AddressGetRequest{TenantID: "tenant", AddressID: "a", Caller: owner}); !errors.As(err, &cancelled) || f.repo.reads != 0 || out != (email.AddressGetResult{}) {
			t.Fatal("an allow after cancellation admitted the read", err)
		}
	})
	t.Run("cancelled before the current decision", func(t *testing.T) {
		f := newAddressCoverageFixture(t)
		ctx, cancel := context.WithCancel(t.Context())
		f.repo.read = func(context.Context) { cancel() }
		var cancelled identity.CancelledError
		if out, err := f.service(t, nil).AddressGet(ctx, email.AddressGetRequest{TenantID: "tenant", AddressID: "a", Caller: owner}); !errors.As(err, &cancelled) || len(f.authorizer.requests) != 1 || out != (email.AddressGetResult{}) {
			t.Fatal("the current decision ran after cancellation", err, len(f.authorizer.requests))
		}
	})
	t.Run("deadline during the decision", func(t *testing.T) {
		f := newAddressCoverageFixture(t)
		f.authorizer.decide = func(ctx context.Context) (authorization.Decision, error) {
			<-ctx.Done()
			return authorization.Decision{Outcome: authorization.Allow, Revision: 1}, nil
		}
		f.config.MaximumDuration = time.Millisecond
		var deadline identity.DeadlineExceededError
		if out, err := f.service(t, nil).AddressGet(t.Context(), email.AddressGetRequest{TenantID: "tenant", AddressID: "a", Caller: owner}); !errors.As(err, &deadline) || out != (email.AddressGetResult{}) {
			t.Fatal("an exhausted query budget was not a deadline", err)
		}
	})
}

func TestAddressQueryProjectionFailsClosed(t *testing.T) {
	t.Parallel()
	owner := addressCoverageCaller("owner", authorization.SubjectUser, "identity.email.address-get")
	t.Run("redaction cancelled", func(t *testing.T) {
		f := newAddressCoverageFixture(t)
		ctx, cancel := context.WithCancel(t.Context())
		visible := f.redact
		f.redact = func(c context.Context, in identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
			cancel()
			return visible(c, in)
		}
		var cancelled identity.CancelledError
		if out, err := f.service(t, nil).AddressGet(ctx, email.AddressGetRequest{TenantID: "tenant", AddressID: "a", Caller: owner}); !errors.As(err, &cancelled) || out != (email.AddressGetResult{}) {
			t.Fatal("a projection decided after cancellation was disclosed", err)
		}
	})
	t.Run("redaction refused", func(t *testing.T) {
		f := newAddressCoverageFixture(t)
		f.redact = func(context.Context, identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
			return identity.RedactionPolicyDecision{}, errors.New("policy down")
		}
		var unavailable identity.UnavailableError
		if out, err := f.service(t, nil).AddressGet(t.Context(), email.AddressGetRequest{TenantID: "tenant", AddressID: "a", Caller: owner}); !errors.As(err, &unavailable) || out != (email.AddressGetResult{}) {
			t.Fatal("a refused redaction disclosed a projection", err)
		}
	})
	t.Run("projection cannot be built", func(t *testing.T) {
		f := newAddressCoverageFixture(t)
		// A primary address whose verification row is missing cannot form a
		// consistent projection.
		f.repo.state.Verifications = f.repo.state.Verifications[1:]
		var unavailable identity.UnavailableError
		if out, err := f.service(t, nil).AddressGet(t.Context(), email.AddressGetRequest{TenantID: "tenant", AddressID: "a", Caller: owner}); !errors.As(err, &unavailable) || out != (email.AddressGetResult{}) {
			t.Fatal("an inconsistent partition produced a projection", err)
		}
	})
	t.Run("repository panic", func(t *testing.T) {
		f := newAddressCoverageFixture(t)
		f.repo.read = func(context.Context) { panic("one@example.test") }
		var unavailable identity.UnavailableError
		if out, err := f.service(t, nil).AddressGet(t.Context(), email.AddressGetRequest{TenantID: "tenant", AddressID: "a", Caller: owner}); !errors.As(err, &unavailable) || strings.Contains(err.Error(), "example") || out != (email.AddressGetResult{}) {
			t.Fatal("a repository panic escaped or leaked", err)
		}
	})
}

func TestAddressListCursorAndDeadline(t *testing.T) {
	t.Parallel()
	owner := addressCoverageCaller("owner", authorization.SubjectUser, "identity.email.address-list")
	t.Run("cursor names an address no longer listed", func(t *testing.T) {
		f := newAddressCoverageFixture(t)
		s := f.service(t, nil)
		first, err := s.AddressList(t.Context(), email.AddressListRequest{TenantID: "tenant", Limit: 1, Caller: owner})
		if err != nil || first.NextCursor == "" {
			t.Fatal("first page", err)
		}
		// Same snapshot versions, but the cursor's last address is now a
		// username: the cursor no longer names a listed email.
		f.repo.state.Identifiers[0].Kind = identity.IdentifierUsername
		var invalid identity.InvalidInputError
		if out, err := s.AddressList(t.Context(), email.AddressListRequest{TenantID: "tenant", Limit: 1, Cursor: first.NextCursor, Caller: owner}); !errors.As(err, &invalid) || invalid.Field != "email_cursor" || out.Addresses != nil {
			t.Fatal("a cursor to an unlisted address resumed a page", err)
		}
	})
	t.Run("deadline during a projection", func(t *testing.T) {
		f := newAddressCoverageFixture(t)
		f.config.MaximumDuration = 20 * time.Millisecond
		calls := 0
		visible := f.redact
		f.redact = func(c context.Context, in identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
			calls++
			decision, err := visible(c, in)
			if calls == 2 {
				<-c.Done()
				// Report a valid decision: the projection's own check
				// after redaction must notice the exhausted budget.
				return decision, err
			}
			return decision, err
		}
		s := f.service(t, nil)
		out, err := s.AddressList(t.Context(), email.AddressListRequest{TenantID: "tenant", Caller: owner})
		var deadline identity.DeadlineExceededError
		if !errors.As(err, &deadline) || out.Addresses != nil {
			t.Fatal("a page finished after its budget was disclosed", err)
		}
	})
	t.Run("list repository panic", func(t *testing.T) {
		f := newAddressCoverageFixture(t)
		f.repo.read = func(context.Context) { panic("one@example.test") }
		var unavailable identity.UnavailableError
		if out, err := f.service(t, nil).AddressList(t.Context(), email.AddressListRequest{TenantID: "tenant", Caller: owner}); !errors.As(err, &unavailable) || out.Outcome != 0 || out.Addresses != nil || out.NextCursor != "" {
			t.Fatal("a list repository panic escaped", err)
		}
	})
}

func TestAdministrativeAddressAuditEdges(t *testing.T) {
	t.Parallel()
	administrator := func(action authorization.Action) authorization.DecisionContext {
		return addressCoverageCaller("administrator", authorization.SubjectUser, action)
	}
	// calls counts the clock readings of one successful audited get, so the
	// rows below can replace the audit's own readings: the direct occurrence
	// time (second to last) and the builder's recording time (last).
	calls := func(t *testing.T) int32 {
		f := newAddressCoverageFixture(t)
		if _, err := f.service(t, &addressAuditSink{}).AddressGet(t.Context(), email.AddressGetRequest{TenantID: "tenant", TargetSubjectID: "owner", AddressID: "a", Caller: administrator("identity.email.address-get")}); err != nil {
			t.Fatal(err)
		}
		return f.clock.calls.Load()
	}(t)
	t.Run("audit failure withholds a get", func(t *testing.T) {
		f := newAddressCoverageFixture(t)
		var unavailable identity.UnavailableError
		out, err := f.service(t, &addressAuditSink{mode: "unknown"}).AddressGet(t.Context(), email.AddressGetRequest{TenantID: "tenant", TargetSubjectID: "owner", AddressID: "a", Caller: administrator("identity.email.address-get")})
		if !errors.As(err, &unavailable) || out != (email.AddressGetResult{}) {
			t.Fatal("an unacknowledged audit disclosed an address", err)
		}
	})
	t.Run("service actor", func(t *testing.T) {
		f := newAddressCoverageFixture(t)
		sink := &addressAuditSink{}
		caller := addressCoverageCaller("worker", authorization.SubjectServiceAccount, "identity.email.address-get")
		if _, err := f.service(t, sink).AddressGet(t.Context(), email.AddressGetRequest{TenantID: "tenant", TargetSubjectID: "owner", AddressID: "a", Caller: caller}); err != nil {
			t.Fatal(err)
		}
		if len(sink.records) != 1 || sink.records[0].Actor().Kind() != audit.ActorService || sink.records[0].Actor().ID() != "worker" {
			t.Fatal("a service read was not audited as a service actor")
		}
	})
	t.Run("audit record cannot be built", func(t *testing.T) {
		f := newAddressCoverageFixture(t)
		f.clock.zeroAt = calls
		sink := &addressAuditSink{}
		var unavailable identity.UnavailableError
		out, err := f.service(t, sink).AddressGet(t.Context(), email.AddressGetRequest{TenantID: "tenant", TargetSubjectID: "owner", AddressID: "a", Caller: administrator("identity.email.address-get")})
		if !errors.As(err, &unavailable) || out != (email.AddressGetResult{}) || len(sink.records) != 0 {
			t.Fatal("an unbuildable audit record disclosed an address", err)
		}
	})
	for _, list := range []bool{false, true} {
		t.Run("audit panic withholds", func(t *testing.T) {
			f := newAddressCoverageFixture(t)
			f.clock.panicAt = calls - 1
			s := f.service(t, &addressAuditSink{})
			var err error
			if list {
				var out email.AddressListResult
				out, err = s.AddressList(t.Context(), email.AddressListRequest{TenantID: "tenant", TargetSubjectID: "owner", Caller: administrator("identity.email.address-list")})
				if out.Addresses != nil {
					t.Fatal("a panicking audit disclosed a page")
				}
			} else {
				var out email.AddressGetResult
				out, err = s.AddressGet(t.Context(), email.AddressGetRequest{TenantID: "tenant", TargetSubjectID: "owner", AddressID: "a", Caller: administrator("identity.email.address-get")})
				if out != (email.AddressGetResult{}) {
					t.Fatal("a panicking audit disclosed an address")
				}
			}
			var unavailable identity.UnavailableError
			if !errors.As(err, &unavailable) {
				t.Fatal("a panicking audit was not unavailable", err)
			}
		})
	}
}

// zeroGet fails a refused get that still returned a result.
func zeroGet(t *testing.T, out email.AddressGetResult, err error) error {
	t.Helper()
	if out != (email.AddressGetResult{}) {
		t.Error("a refused get returned a result")
	}
	return err
}

// zeroList fails a refused list that still returned a page.
func zeroList(t *testing.T, out email.AddressListResult, err error) error {
	t.Helper()
	if out.Outcome != 0 || out.Addresses != nil || out.NextCursor != "" {
		t.Error("a refused list returned a page")
	}
	return err
}
