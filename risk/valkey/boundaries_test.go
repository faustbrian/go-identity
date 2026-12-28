package valkey

import (
	"bytes"
	"context"
	"encoding"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

func TestSensitiveNativeValuesRefuseFormattingAndEncoding(t *testing.T) {
	for name, value := range map[string]any{
		"credential": nativeCredential{username: "default", password: "fixture-secret"},
		"config":     nativeTransportConfig{endpoint: "rediss://fixture-secret.test:6379"},
		"transport":  &nativeTransport{},
		"dispatcher": mutationDispatcher{},
		"checkpoint": GlobalCompromiseCheckpoint{},
	} {
		if rendered := fmt.Sprintf("%v %+v", value, value); !strings.Contains(rendered, "(redacted)") || strings.Contains(rendered, "fixture-secret") {
			t.Fatal("a sensitive value was formatted", name, rendered)
		}
		if data, err := json.Marshal(value); !errors.Is(err, risk.ErrSensitiveSerialization) || data != nil {
			t.Fatal("a sensitive value was JSON encoded", name, err)
		}
		text, ok := value.(encoding.TextMarshaler)
		if !ok {
			t.Fatal("a sensitive value lost its refusing MarshalText", name)
		}
		if data, err := text.MarshalText(); !errors.Is(err, risk.ErrSensitiveSerialization) || data != nil {
			t.Fatal("a sensitive value was text encoded", name, err)
		}
	}
	if (GlobalCompromiseCheckpoint{}).Cascade() != "" {
		t.Fatal("a zero checkpoint named a cascade")
	}
}

func TestNativeHostnameRequiresDNSLabels(t *testing.T) {
	for _, host := range []string{"valkey..test", "-valkey.test", "valkey-.test", strings.Repeat("a", 64) + ".test", "valkey_a.test"} {
		if nativeHostname(host) {
			t.Fatal("a malformed hostname was accepted", host)
		}
	}
	if !nativeHostname("valkey-a.test") || !nativeHostname(strings.Repeat("a", 63)+".test") {
		t.Fatal("a valid hostname was refused")
	}
}

func TestCheckTopologyRefusesBeforeProbing(t *testing.T) {
	var zero VelocityRecovery
	if err := zero.CheckTopology(context.Background()); !errors.Is(err, risk.ErrInvalidVelocityRecovery) {
		t.Fatal("a zero owner probed", err)
	}
	transport, fixture := nativeFixture(t, func([]string) string { return "-ERR unused\r\n" })
	owner := VelocityRecovery{state: &ownedRecovery{transport: transport}}
	var missing context.Context
	if err := owner.CheckTopology(missing); !errors.Is(err, risk.ErrInvalidVelocityRecovery) {
		t.Fatal("a nil context probed", err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := transport.checkTopology(canceled, time.Now); !errors.Is(err, context.Canceled) {
		t.Fatal("a canceled check probed", err)
	}
	fixture.mu.Lock()
	dials := fixture.dials
	fixture.mu.Unlock()
	if dials != 0 {
		t.Fatal("a refused check dialled the endpoint", dials)
	}
}

func TestProbeRefusesAMalformedProfileReply(t *testing.T) {
	transport, fixture := nativeFixture(t, func([]string) string { return "-ERR unused\r\n" })
	fixture.mu.Lock()
	// Three facts where the standalone profile returns two.
	fixture.profileReply = func() string { return nativeArray([]string{strings.Repeat("b", 40), "0", "extra"}) }
	fixture.mu.Unlock()
	err := transport.checkTopology(context.Background(), time.Now)
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "does not match the standalone profile") {
		t.Fatal("a malformed profile reply passed the probe", err)
	}
}

func TestCheckTopologyReturnsTheCallersCancellationFromTheProbe(t *testing.T) {
	transport, fixture := nativeFixture(t, func([]string) string { return "-ERR unused\r\n" })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fixture.mu.Lock()
	fixture.profileReply = func() string { cancel(); return nativeArray([]string{strings.Repeat("b", 40), "0"}) }
	fixture.mu.Unlock()
	if err := transport.checkTopology(ctx, time.Now); !errors.Is(err, context.Canceled) {
		t.Fatal("the caller's cancellation became a topology result", err)
	}
	transport.topologyProbe.mu.Lock()
	cached := !transport.topologyProbe.at.IsZero()
	transport.topologyProbe.mu.Unlock()
	if cached {
		t.Fatal("a canceled probe was cached")
	}
}

func TestPlanRefusesMalformedHistoryTargets(t *testing.T) {
	p, keys, c := commandFixture(t, 9, 8)
	layout, err := newCommandLayout("private-deployment", bytes.Repeat([]byte{0x71}, 32), p, keys)
	if err != nil {
		t.Fatal(err)
	}
	binding := prepareFixture(t, c, "private-tenant", "private-attempt", "2001:db8::1").Bindings()
	if _, err := layout.plan(binding, [16]byte{1}, [32]byte{2}); err != nil {
		t.Fatal("a well-formed binding was refused", err)
	}
	// plan also addresses authenticated journal history, so it re-checks
	// each target's keys rather than trusting a live command's validation.
	for name, edit := range map[string]func(*risk.CounterBinding){
		"no keys": func(b *risk.CounterBinding) { b.Targets[0].Keys = nil },
		// Five distinct well-formed keys, so only the four-key bound refuses.
		"five keys": func(b *risk.CounterBinding) {
			k := b.Targets[0].Keys[0]
			b.Targets[0].Keys = nil
			for i := range 5 {
				b.Targets[0].Keys = append(b.Targets[0].Keys, risk.CounterKey{Version: k.Version, Encoded: "rv1:" + strconv.FormatUint(uint64(k.Version), 10) + ":" + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(0x40 + i)}, 32))})
			}
		},
		"malformed key": func(b *risk.CounterBinding) { b.Targets[0].Keys[0].Encoded = "not-a-key" },
		"duplicate key": func(b *risk.CounterBinding) { b.Targets[1].Keys[0] = b.Targets[0].Keys[0] },
	} {
		b := binding
		b.Targets = slices.Clone(binding.Targets)
		for i := range b.Targets {
			b.Targets[i].Keys = slices.Clone(binding.Targets[i].Keys)
		}
		edit(&b)
		if _, err := layout.plan(b, [16]byte{1}, [32]byte{2}); !errors.Is(err, risk.ErrInvalidCounterCommand) {
			t.Fatal("a malformed history target was planned", name, err)
		}
	}
}

func TestProfileFactsRequireLowerHexIdentities(t *testing.T) {
	if _, ok := parseProfile(TopologyStandalone, []string{strings.Repeat("b", 40), "0"}); !ok {
		t.Fatal("a valid standalone profile was refused")
	}
	if _, ok := parseProfile(TopologyStandalone, []string{strings.Repeat("B", 40), "0"}); ok {
		t.Fatal("an upper-case boot identity was accepted")
	}
}
