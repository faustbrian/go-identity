package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// organizationDeleteContextKey marks the caller's context in tests.
type organizationDeleteContextKey struct{}

// recordingOrganizationDeleter stands in for the fixture's native driver.
type recordingOrganizationDeleter struct {
	calls  int
	got    identitytest.OrganizationDeleteRequest
	ctx    context.Context
	result identitytest.OrganizationDeleteResult
	err    error
}

func (d *recordingOrganizationDeleter) DeleteOrganizationFixture(ctx context.Context, r identitytest.OrganizationDeleteRequest) (identitytest.OrganizationDeleteResult, error) {
	d.calls++
	d.got, d.ctx = r, ctx
	return d.result, d.err
}

func TestIdentitytestOrganizationDeletePassesTheSelectorUnchanged(t *testing.T) {
	for _, outcome := range []identitytest.OrganizationDeleteOutcome{identitytest.OrganizationDeleteCompleted, identitytest.OrganizationDeleteAbsent} {
		d := &recordingOrganizationDeleter{result: identitytest.OrganizationDeleteResult{Outcome: outcome}}
		ctx := context.WithValue(t.Context(), organizationDeleteContextKey{}, "fixture")
		got, err := identitytest.IdentitytestOrganizationDelete(t, ctx, d, identitytest.OrganizationDeleteRequest{OrganizationID: "org-fixture"})
		if err != nil || got.Outcome != outcome || d.calls != 1 || d.got.OrganizationID != "org-fixture" || d.ctx != ctx {
			t.Fatal("the helper changed the selector, context or outcome", outcome, got, err)
		}
	}
}

func TestIdentitytestOrganizationDeleteRefusesInvalidInputBeforeTheDeleter(t *testing.T) {
	var nilDeleter *recordingOrganizationDeleter
	for name, call := range map[string]func(d *recordingOrganizationDeleter) error{
		"nil owner": func(d *recordingOrganizationDeleter) error {
			_, err := identitytest.IdentitytestOrganizationDelete(nil, t.Context(), d, identitytest.OrganizationDeleteRequest{OrganizationID: "org"})
			return err
		},
		"nil deleter": func(*recordingOrganizationDeleter) error {
			_, err := identitytest.IdentitytestOrganizationDelete(t, t.Context(), nil, identitytest.OrganizationDeleteRequest{OrganizationID: "org"})
			return err
		},
		"typed nil deleter": func(*recordingOrganizationDeleter) error {
			_, err := identitytest.IdentitytestOrganizationDelete(t, t.Context(), nilDeleter, identitytest.OrganizationDeleteRequest{OrganizationID: "org"})
			return err
		},
		"nil context": func(d *recordingOrganizationDeleter) error {
			//glippy:ignore nil-context -- this test proves a nil context is rejected.
			_, err := identitytest.IdentitytestOrganizationDelete(t, nil, d, identitytest.OrganizationDeleteRequest{OrganizationID: "org"})
			return err
		},
		"empty id": func(d *recordingOrganizationDeleter) error {
			_, err := identitytest.IdentitytestOrganizationDelete(t, t.Context(), d, identitytest.OrganizationDeleteRequest{})
			return err
		},
		"space in id": func(d *recordingOrganizationDeleter) error {
			_, err := identitytest.IdentitytestOrganizationDelete(t, t.Context(), d, identitytest.OrganizationDeleteRequest{OrganizationID: "org fixture"})
			return err
		},
		"control character in id": func(d *recordingOrganizationDeleter) error {
			_, err := identitytest.IdentitytestOrganizationDelete(t, t.Context(), d, identitytest.OrganizationDeleteRequest{OrganizationID: "org\x7ffixture"})
			return err
		},
		"invalid utf-8 id": func(d *recordingOrganizationDeleter) error {
			_, err := identitytest.IdentitytestOrganizationDelete(t, t.Context(), d, identitytest.OrganizationDeleteRequest{OrganizationID: "org\xff"})
			return err
		},
		"oversized id": func(d *recordingOrganizationDeleter) error {
			_, err := identitytest.IdentitytestOrganizationDelete(t, t.Context(), d, identitytest.OrganizationDeleteRequest{OrganizationID: strings.Repeat("a", 129)})
			return err
		},
	} {
		d := &recordingOrganizationDeleter{result: identitytest.OrganizationDeleteResult{Outcome: identitytest.OrganizationDeleteCompleted}}
		var invalid identity.InvalidInputError
		if err := call(d); !errors.As(err, &invalid) || d.calls != 0 {
			t.Fatal("invalid input reached the deleter or was not refused", name, err)
		}
	}
}

func TestIdentitytestOrganizationDeleteHonorsADoneContextBeforeTheDeleter(t *testing.T) {
	d := &recordingOrganizationDeleter{result: identitytest.OrganizationDeleteResult{Outcome: identitytest.OrganizationDeleteCompleted}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, err := identitytest.IdentitytestOrganizationDelete(t, ctx, d, identitytest.OrganizationDeleteRequest{OrganizationID: "org"})
	if !errors.Is(err, context.Canceled) || got.Outcome != 0 || d.calls != 0 {
		t.Fatal("a cancelled context reached the deleter", got, err, d.calls)
	}
}

func TestIdentitytestOrganizationDeleteNeverReportsAZeroOutcome(t *testing.T) {
	d := &recordingOrganizationDeleter{}
	got, err := identitytest.IdentitytestOrganizationDelete(t, t.Context(), d, identitytest.OrganizationDeleteRequest{OrganizationID: "org"})
	var unavailable identity.UnavailableError
	if !errors.As(err, &unavailable) || got.Outcome != 0 || d.calls != 1 {
		t.Fatal("a deleter answer without an outcome was accepted", got, err)
	}
	d = &recordingOrganizationDeleter{result: identitytest.OrganizationDeleteResult{Outcome: 9}}
	if _, err := identitytest.IdentitytestOrganizationDelete(t, t.Context(), d, identitytest.OrganizationDeleteRequest{OrganizationID: "org"}); !errors.As(err, &unavailable) {
		t.Fatal("an unknown outcome was accepted", err)
	}
}

func TestIdentitytestOrganizationDeleteReturnsTheDeleterErrorWithoutAnOutcome(t *testing.T) {
	pending := identity.UnavailableError{}
	d := &recordingOrganizationDeleter{result: identitytest.OrganizationDeleteResult{Outcome: identitytest.OrganizationDeleteCompleted}, err: fmt.Errorf("closure pending: %w", pending)}
	got, err := identitytest.IdentitytestOrganizationDelete(t, t.Context(), d, identitytest.OrganizationDeleteRequest{OrganizationID: "org"})
	if !errors.Is(err, pending) || got.Outcome != 0 {
		t.Fatal("a deleter error was hidden or paired with an outcome", got, err)
	}
}

func TestOrganizationDeleteRequestDeniesExport(t *testing.T) {
	r := identitytest.OrganizationDeleteRequest{OrganizationID: "org-secret"}
	if _, err := json.Marshal(r); err == nil {
		t.Fatal("request JSON export allowed")
	}
	if _, err := r.MarshalText(); err == nil {
		t.Fatal("request text export allowed")
	}
	if s := fmt.Sprintf("%v %+v %#v", r, r, r); strings.Contains(s, "org-secret") {
		t.Fatal("request formatting disclosed the selector")
	}
}
