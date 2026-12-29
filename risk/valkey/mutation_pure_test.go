package valkey

import (
	"bytes"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

// Scopes, credentials and counter keys accept each bound at its limit and
// refuse a key that is not exactly its versioned canonical form.
func TestScopeCredentialAndCounterKeyBounds(t *testing.T) {
	for value, ok := range map[string]bool{strings.Repeat("s", 128): true, strings.Repeat("s", 129): false, "!": true, "~": true, " ": false, "\x7f": false} {
		if boundedScope(value) != ok {
			t.Fatal("a scope bound moved", strconv.Quote(value))
		}
	}
	for size, ok := range map[int]bool{1: true, 4096: true, 0: false, 4097: false} {
		if _, err := newNativeCredential("default", bytes.Repeat([]byte{'p'}, size)); ok != (err == nil) {
			t.Fatal("a password bound moved", size, err)
		}
	}
	tail := strings.Repeat("A", 43)
	for name, tc := range map[string]struct {
		key risk.CounterKey
		ok  bool
	}{
		"a canonical key":          {risk.CounterKey{Version: 9, Encoded: "rv1:9:" + tail}, true},
		"version zero":             {risk.CounterKey{Version: 0, Encoded: "rv1:0:" + tail}, false},
		"no version prefix":        {risk.CounterKey{Version: 9, Encoded: tail}, false},
		"a non-canonical tail":     {risk.CounterKey{Version: 9, Encoded: "rv1:9:" + strings.Repeat("A", 42) + "B"}, false},
		"another version's prefix": {risk.CounterKey{Version: 9, Encoded: "rv1:8:" + tail}, false},
	} {
		if validCounterKey(tc.key) != tc.ok {
			t.Fatal("a counter key bound moved", name)
		}
	}
}

// Digest keys must strictly descend by version: a repeated version is
// refused like an ascending one.
func TestNewCommandLayoutRefusesARepeatedKeyVersion(t *testing.T) {
	p, keys, _ := commandFixture(t, 9, 8)
	repeated, err := risk.NewCounterDigestKey(9, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newCommandLayout("native-test", bytes.Repeat([]byte{1}, 32), p, []risk.CounterDigestKey{keys[0], repeated}); err == nil {
		t.Fatal("a repeated key version was accepted")
	}
}

// The capacity probes are capacityProbeCount consecutive replay slots
// modulo maximumReplayEntries, starting at the slot the replay digest seeds.
func TestPlanCapacityProbesAreConsecutiveSlots(t *testing.T) {
	plan := scriptPlan(t, "capacity-probes", 9)
	seed, err := strconv.ParseUint(hex.EncodeToString(plan.replay[:])[:4], 16, 16)
	if err != nil {
		t.Fatal(err)
	}
	for i := range capacityProbeCount {
		suffix := ":capacity:" + strconv.FormatUint((seed+uint64(i))%maximumReplayEntries, 10)
		if !strings.HasSuffix(plan.keys[2+i], suffix) {
			t.Fatal("a capacity probe left its slot", i, plan.keys[2+i])
		}
	}
}

// A recovery fence has exactly five fields.
func TestRecoveryFenceFieldsRefusesAnExtraField(t *testing.T) {
	epoch, owner := strings.Repeat("1", 32), strings.Repeat("2", 32)
	marker := "replaying|" + epoch + "|1|" + owner + "|1234"
	if _, ok := recoveryFenceFields(marker, epoch); !ok {
		t.Fatal("a valid fence was refused")
	}
	if _, ok := recoveryFenceFields(marker+"|extra", epoch); ok {
		t.Fatal("a fence with a sixth field was accepted")
	}
}

// An empty hash tag is no tag: the whole key is hashed.
func TestClusterHashSlotIgnoresAnEmptyTag(t *testing.T) {
	if clusterHashSlot("{}x") == clusterHashSlot("{}y") {
		t.Fatal("an empty hash tag selected the slot")
	}
}

// An announced address may leave its IP empty; the hostname and port are
// what the owner dials.
func TestClusterAnnouncedEndpointAcceptsAnEmptyIP(t *testing.T) {
	host, port, ok := clusterAnnouncedEndpoint(":7001@17001,valkey-a.test")
	if !ok || host != "valkey-a.test" || port != "7001" {
		t.Fatal("an announced endpoint without an IP was refused", host, port)
	}
}

// The recovery marker carries the lease expiry as a positive whole
// microsecond no later than the exact-integer maximum.
func TestOwnedRecoveryMarkerExpiryBounds(t *testing.T) {
	lease := risk.VelocityLeaseBinding{Generation: 1}
	lease.Epoch[0], lease.Owner[0] = 1, 2
	for name, tc := range map[string]struct {
		expires time.Time
		ok      bool
	}{
		"the latest expiry":     {time.UnixMicro(int64(maximumExactInteger)), true},
		"a sub-microsecond one": {time.UnixMicro(1_800_000_000_000_000).Add(time.Nanosecond), false},
	} {
		lease.ExpiresAt = tc.expires
		if _, err := ownedRecoveryMarker(lease); tc.ok != (err == nil) {
			t.Fatal("a recovery marker expiry bound moved", name, err)
		}
	}
}

// A recorded receipt is read for at most four targets, and a field of 128
// bytes, such as a long dimension, is accepted.
func TestDecodeRecordedReceiptBounds(t *testing.T) {
	window := 5 * time.Minute
	observed := int64(1_800_000_000_000_000)
	receipt := func(dimensions ...string) (risk.CounterBinding, []string) {
		b := risk.CounterBinding{Fingerprint: strings.Repeat("f", 64), Window: window}
		reply := []string{"committed", b.Fingerprint, strconv.FormatInt(observed, 10)}
		for _, dimension := range dimensions {
			b.Targets = append(b.Targets, risk.CounterTarget{Dimension: risk.Dimension(dimension)})
			reply = append(reply, dimension, "1", strconv.FormatInt(observed, 10), strconv.FormatInt(observed+window.Microseconds(), 10))
		}
		return b, reply
	}
	if b, reply := receipt(strings.Repeat("d", 128)); func() bool { _, ok := decodeRecordedReceipt(b, reply); return !ok }() {
		t.Fatal("a 128-byte dimension was refused")
	}
	if b, reply := receipt("a", "b", "c", "d", "e"); func() bool { _, ok := decodeRecordedReceipt(b, reply); return ok }() {
		t.Fatal("a five-target receipt was read")
	}
}
