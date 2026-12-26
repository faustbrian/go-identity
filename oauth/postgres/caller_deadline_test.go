package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauthproxy "github.com/faustbrian/go-identity/oauth/proxy"
	"github.com/jackc/pgx/v5"
)

// lateTimerContext has passed its deadline before its timer set Err, as when
// the driver cancels a statement at the deadline first.
type lateTimerContext struct{ context.Context }

func (lateTimerContext) Deadline() (time.Time, bool) { return time.Now().Add(-time.Second), true }
func (lateTimerContext) Err() error                  { return nil }

// Before CallerCause these classifiers mapped a driver cancel at the
// deadline to an outage, or a denial, because the timer had not yet set Err.
func TestOAuthFailuresReportAPassedDeadline(t *testing.T) {
	late := lateTimerContext{context.Background()}
	for name, err := range map[string]error{
		"provider refresh read": providerRefreshReadError(late, errors.New("canceled")),
		"provider info read":    providerInfoReadError(late, pgx.ErrNoRows),
		"retirement custody":    providerRetirementCustodyDenial(late),
		"preview store":         proxyPreviewStoreFailure(late),
		"reauthentication read": reauthenticationReadError(late),
		"provider authority":    providerAuthorityFailure(late),
		"anonymization":         oauthAnonymizationFailure(late),
		"RP verifier":           rpVerifierFailure(late),
		"proxy binding":         proxyBindingFailure(late),
	} {
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(name, "failure at the deadline was not the caller's deadline", err)
		}
	}
	if err := providerInfoReadError(context.Background(), pgx.ErrNoRows); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("an absent provider row with a live context was not a denial", err)
	}
}

// A deadline that lands during the authority recheck after a committed proxy
// start withholds the URL as unavailable, never as a denial of a start that
// committed; so does an evidence expiry reached there.
func TestProxyStartDeliveryCutoffAfterCommitIsNeverADenial(t *testing.T) {
	late := lateTimerContext{context.Background()}
	if err := proxyStartDeliveryCutoff(late, time.Now().Add(time.Minute)); !errors.Is(err, oauthproxy.InitiationUnavailable) || errors.Is(err, oauthproxy.InitiationDenied) {
		t.Fatal("a deadline after a committed start was not unavailable", err)
	}
	if err := proxyStartDeliveryCutoff(context.Background(), time.Now().Add(-time.Second)); !errors.Is(err, oauthproxy.InitiationUnavailable) {
		t.Fatal("an expiry after a committed start was not unavailable", err)
	}
	if err := proxyStartDeliveryCutoff(context.Background(), time.Now().Add(time.Minute)); err != nil {
		t.Fatal("a live committed start was withheld", err)
	}
}
