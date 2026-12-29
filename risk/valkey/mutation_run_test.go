package valkey

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/risk"
)

// A post-effect profile failure on a live context keeps the effect and
// reports the profile failure, never a clean success.
func TestPostEffectProfileFailureReportsTheProfileFault(t *testing.T) {
	transport, fixture := nativeFixture(t, func([]string) string { return nativeArray([]string{"done", "effect"}) })
	var profiles int
	fixture.mu.Lock()
	fixture.profileReply = func() string {
		profiles++
		if profiles > 1 {
			return nativeArray([]string{"unavailable", ""})
		}
		return nativeArray([]string{strings.Repeat("b", 40), "0"})
	}
	fixture.mu.Unlock()
	values, err := transport.executeScript(context.Background(), "return {'done','effect'}", []string{"irv2:{tenant}:probe"}, nil)
	if err == nil || errors.Is(err, context.Canceled) || len(values) != 2 || values[0] != "done" {
		t.Fatal("a post-effect profile failure was reported as success or lost the effect", values, err)
	}
}

// A transport missing its connection slots or its dialler refuses work
// before any IO.
func TestRunScriptRefusesAnIncompleteTransport(t *testing.T) {
	transport, _ := nativeFixture(t, func([]string) string { return nativeArray([]string{"done", "effect"}) })
	run := func() error {
		_, err := transport.runScript(context.Background(), "return 1", []string{"irv2:{tenant}:probe"}, nil, true)
		return err
	}
	slots, dial := transport.slots, transport.dial
	transport.slots = nil
	noSlots := run()
	transport.slots, transport.dial = slots, nil
	noDial := run()
	transport.dial = dial
	if !errors.Is(noSlots, risk.ErrInvalidPolicy) || !errors.Is(noDial, risk.ErrInvalidPolicy) {
		t.Fatal("an incomplete transport ran a script", noSlots, noDial)
	}
}

// A mutation reply of one field is an unknown outcome, never read past
// its end.
func TestDecodeMutationReplyRefusesASingleField(t *testing.T) {
	_, _, c := commandFixture(t, 9)
	command := prepareFixture(t, c, "tenant", "single-field", "192.0.2.1")
	for _, reply := range [][]string{{"committed"}, {}} {
		if _, err := decodeMutationReply(command, reply); !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatal("a short mutation reply was not an unknown outcome", reply, err)
		}
	}
}
