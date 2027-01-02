package anonymoushttp_test

import (
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	anonymoushttp "github.com/faustbrian/go-identity/http/anonymous"
)

func TestDeletionConstructorAdmitsItsExactDurationBounds(t *testing.T) {
	for _, d := range []time.Duration{time.Millisecond, 30 * time.Second} {
		c, _, _, _ := deletionFixture(t)
		c.MaximumDuration = d
		if h, err := anonymoushttp.NewDeletionHandler(c); err != nil || h == nil {
			t.Fatal("a deletion duration at its exact bound was refused", d, err)
		}
	}
}

func TestDeletionTransportRefusesEachURLAlternativeAlone(t *testing.T) {
	for name, edit := range map[string]func(*http.Request){
		"query":       func(r *http.Request) { r.URL.RawQuery = "a=b" },
		"empty query": func(r *http.Request) { r.URL.ForceQuery = true },
		"trailer":     func(r *http.Request) { r.Trailer = http.Header{"X-Trailer": {"1"}} },
	} {
		c, owner, _, request := deletionFixture(t)
		r := request()
		edit(r)
		// Keep the request line consistent so only this route's own check
		// can refuse the alternative.
		r.RequestURI = r.URL.RequestURI()
		got := serveDeletionCoverage(t, c, r)
		if got.status != 400 || got.out.Error != "invalid_request" || got.out.CommitOutcome != "none" || owner.reads != 0 || owner.calls != 0 {
			t.Fatal("a URL alternative reached deletion work", name, got.status, got.out)
		}
	}
}

func TestDeletionRefusesAPublicHost(t *testing.T) {
	c, owner, _, request := deletionFixture(t)
	c.Network.PublicHosts = []string{"login.example"}
	r := request()
	r.Host = "login.example"
	got := serveDeletionCoverage(t, c, r)
	if got.status != 421 || got.out.Error != "misdirected_request" || owner.reads != 0 || owner.calls != 0 {
		t.Fatal("a public host reached deletion work", got.status, got.out)
	}
}

func TestDeletionRetryAfterRoundsAWholeSecondExactly(t *testing.T) {
	c, owner, _, request := deletionFixture(t)
	owner.result.Outcome, owner.result.RetryAfter, owner.err = identity.CommitOutcomeInProgress, 2*time.Second, nil
	got := serveDeletionCoverage(t, c, request())
	if got.status != 409 || got.out.Error != "in_progress" || got.header.Get("Retry-After") != "2" {
		t.Fatal("a whole-second retry was not reported exactly", got.status, got.header.Get("Retry-After"))
	}
}

func TestDeletionUnknownOutcomeNeverMapsItsError(t *testing.T) {
	c, owner, _, request := deletionFixture(t)
	owner.result.Outcome, owner.err = identity.CommitOutcomeUnknown, identity.ForbiddenError{}
	got := serveDeletionCoverage(t, c, request())
	if got.status != 503 || got.out.Error != "unavailable" || got.out.CommitOutcome != "unknown" || got.out.Deleted {
		t.Fatal("an unknown deletion outcome answered its error's refusal", got.status, got.out)
	}
}
