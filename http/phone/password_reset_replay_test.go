package phonehttp_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	identity "github.com/faustbrian/go-identity"
	phonehttp "github.com/faustbrian/go-identity/http/phone"
	"github.com/faustbrian/go-identity/phone"
)

// replayResetOwner adds the committed-replay probe. A key holds a committed
// original only for the exact number it was first sent with.
type replayResetOwner struct {
	*resetTransportOwner
	committed map[string]string
	probes    int
	probeErr  error
}

func (o *replayResetOwner) KeyedPasswordResetRequestReplay(_ context.Context, r phone.PasswordResetInitiationRiskRequest, key identity.IdempotencyKey, _ []string) (bool, error) {
	o.probes++
	spec, err := r.Bindings()
	if err != nil {
		return false, err
	}
	if o.probeErr != nil {
		// A transport that ignored the error would skip the budget.
		return true, o.probeErr
	}
	digest, _ := key.Digest([32]byte{1})
	number, _ := spec.Number.Record()
	return o.committed[string(digest[:])] == number.E164, nil
}

var _ phonehttp.KeyedPasswordResetRequestReplayer = (*replayResetOwner)(nil)

func TestPasswordResetRequestCommittedReplaySkipsOnlyTheDestinationBudget(t *testing.T) {
	c, inner, base := resetTransportFixture(t)
	owner := &replayResetOwner{resetTransportOwner: inner, committed: map[string]string{}}
	c.Service = owner
	h, err := phonehttp.NewPasswordResetRequestHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	send := func(key, number string) int {
		t.Helper()
		r := base.Clone(t.Context())
		r = replaceResetBody(r, `{"commandID":"AgICAgICAgICAgICAgICAg","riskIssuanceCommandID":"AwMDAwMDAwMDAwMDAwMDAw","flowID":"BAQEBAQEBAQEBAQEBAQEBA","number":"`+number+`"}`)
		r.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	requests := func() int {
		n := 0
		for _, e := range owner.events {
			if e == "request" {
				n++
			}
		}
		return n
	}
	// Spend the number's destination budget.
	spent := 0
	for i := range 20 {
		if code := send("reset-"+string(rune('a'+i)), "+12025550123"); code == http.StatusTooManyRequests {
			break
		} else if code != http.StatusAccepted {
			t.Fatal("unexpected budget status", code)
		}
		spent++
	}
	if spent == 0 || spent == 20 {
		t.Fatal("destination budget not observed", spent)
	}
	key, _ := identity.NewIdempotencyKey([]byte("reset-a"))
	digest, _ := key.Digest([32]byte{1})
	owner.committed[string(digest[:])] = "+12025550123"
	// A committed replay of the same body skips the spent destination budget.
	before := requests()
	if code := send("reset-a", "+12025550123"); code != http.StatusAccepted || requests() != before+1 {
		t.Fatal("a committed replay was charged or not replayed", code)
	}
	// The same key with a different body is not a replay: it is charged.
	if code := send("reset-a", "+12025550124"); code != http.StatusAccepted {
		t.Fatal("unexpected status for another number", code)
	}
	for i := 0; i < 20; i++ {
		if code := send("reset-a", "+12025550124"); code == http.StatusTooManyRequests {
			break
		}
		if i == 19 {
			t.Fatal("a different body under a committed key was never charged")
		}
	}
	// A probe error is never a skip.
	owner.probeErr = errors.New("probe outage")
	if code := send("reset-a", "+12025550123"); code != http.StatusTooManyRequests {
		t.Fatal("a probe error skipped the budget", code)
	}
}
