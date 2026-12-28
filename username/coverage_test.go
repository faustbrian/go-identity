package username_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-identity/username"
)

func TestAvailabilityRequestRefusesDisclosure(t *testing.T) {
	r := username.AvailabilityRequest{}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if out := fmt.Sprintf(verb, r); out != "username.AvailabilityRequest(redacted)" {
			t.Fatal("availability diagnostic disclosed input", verb, out)
		}
	}
	if _, err := json.Marshal(r); !errors.Is(err, username.ErrDisclosure) {
		t.Fatal("implicit availability JSON export", err)
	}
	if _, err := r.MarshalText(); !errors.Is(err, username.ErrDisclosure) {
		t.Fatal("implicit availability text export", err)
	}
}

func TestRenameRequestRefusesTextExportAndRedactsLogs(t *testing.T) {
	r := renameRequest(t)
	if _, err := r.MarshalText(); !errors.Is(err, username.ErrDisclosure) {
		t.Fatal("implicit rename text export", err)
	}
	if got := r.LogValue().String(); got != "username.RenameRequest(redacted)" || strings.Contains(got, r.Username) {
		t.Fatal("rename log value disclosed input", got)
	}
}

func TestRenameRequestRejectsMalformedTenantAndSubjectIdentifiers(t *testing.T) {
	r := renameRequest(t)
	tenant := r
	tenant.Caller = r.Caller.Clone()
	tenant.TenantID, tenant.Caller.Request.Tenant = "tenant id", "tenant id"
	if !errors.Is(tenant.Validate(), username.ErrInvalid) {
		t.Fatal("malformed tenant identifier admitted")
	}
	subject := r
	subject.Caller = r.Caller.Clone()
	subject.Caller.Request.Subject.ID, subject.Caller.Request.Resource.ID = "user id", authorization.ResourceID("user id")
	if !errors.Is(subject.Validate(), username.ErrInvalid) {
		t.Fatal("malformed subject identifier admitted")
	}
}

func TestPolicyAccessorsReportFrozenBounds(t *testing.T) {
	var none *username.Policy
	if none.ProfileID() != "" || none.EnrollmentBounds() != (username.EnrollmentBounds{}) {
		t.Fatal("nil policy reported a profile or bounds")
	}
	latin := reference(t)
	if latin.ProfileID() != username.ProfileID ||
		latin.EnrollmentBounds() != (username.EnrollmentBounds{MinimumCodepoints: username.MinimumCodepoints, MaximumCodepoints: username.MaximumCodepoints}) {
		t.Fatal("default policy lost its profile or enrollment bounds", latin.EnrollmentBounds())
	}
	bounds := username.EnrollmentBounds{MinimumCodepoints: 2, MaximumCodepoints: 20}
	bounded, err := username.NewPolicyWithEnrollmentBounds(username.ReferencePolicySpec(), bounds)
	if err != nil {
		t.Fatal(err)
	}
	if bounded.ProfileID() != username.BoundedProfileID || bounded.EnrollmentBounds() != bounds {
		t.Fatal("configured policy lost its profile or enrollment bounds", bounded.EnrollmentBounds())
	}
}

// A display that meets the lookup minimum only through a combining mark is
// refused once composition shortens its canonical form below that minimum.
func TestCanonicalizeRejectsCanonicalBelowLookupMinimum(t *testing.T) {
	p := reference(t)
	if _, err := p.Canonicalize(context.Background(), "a\u0301b"); !errors.Is(err, username.ErrInvalid) {
		t.Fatal("composed canonical below the lookup minimum admitted", err)
	}
	if n, err := p.Canonicalize(context.Background(), "a\u0301bc"); err != nil || n.Record().Canonical != "ábc" {
		t.Fatal("composed canonical at the lookup minimum refused", err)
	}
}

// An enrollment budget already spent before validation runs denies as
// canceled, with or without validators, and never returns a partial name.
func TestValidateDeniesWhenTheValidationBudgetIsSpent(t *testing.T) {
	for name, validators := range map[string][]username.Validator{
		"no validators": nil,
		"validator":     {func(context.Context, username.Name) error { return nil }},
	} {
		spec := username.ReferencePolicySpec()
		spec.ValidationTimeout = time.Nanosecond
		spec.Validators = validators
		p, err := username.NewPolicy(spec)
		if err != nil {
			t.Fatal(err)
		}
		// A one-nanosecond budget has normally expired once the bounded
		// context exists; retry the rare call that observed it unexpired.
		denied := false
		for range 1000 {
			n, err := p.Validate(context.Background(), "kevin")
			if errors.Is(err, username.ErrCanceled) {
				if n.Record() != (username.Record{}) {
					t.Fatal(name, "spent budget returned a partial name")
				}
				denied = true
				break
			}
			if err != nil {
				t.Fatal(name, "unexpected validation error", err)
			}
		}
		if !denied {
			t.Fatal(name, "spent validation budget never denied")
		}
	}
}

// cancelAfterContext reports no error for its first checks, then cancellation,
// so a cancel that lands while normalization runs is observed deterministically.
type cancelAfterContext struct {
	context.Context
	checks *int
	after  int
}

func (c cancelAfterContext) Err() error {
	*c.checks++
	if *c.checks > c.after {
		return context.Canceled
	}
	return nil
}

func TestCanonicalizeDeniesCancellationDuringNormalization(t *testing.T) {
	p := reference(t)
	checks := 0
	ctx := cancelAfterContext{Context: context.Background(), checks: &checks, after: 1}
	if n, err := p.Canonicalize(ctx, "kevin"); !errors.Is(err, username.ErrCanceled) || n.Record() != (username.Record{}) {
		t.Fatal("cancellation during normalization returned a name", err)
	}
	if checks < 2 {
		t.Fatal("canonicalization did not recheck cancellation after normalizing", checks)
	}
}
