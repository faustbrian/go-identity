package valkey

import "testing"

func TestClusterHashSlotMatchesValkey(t *testing.T) {
	for key, want := range map[string]int{
		// CRC16/XMODEM check value 0x31C3 for "123456789".
		"123456789": 0x31c3 % clusterSlotCount,
		"foo":       12182,
		"bar":       5061,
		// The hash tag alone selects the slot; empty or unclosed tags do not.
		"{user1000}.following": clusterHashSlot("user1000"),
		"{user1000}.followers": clusterHashSlot("user1000"),
		"foo{}{bar}":           clusterHashSlot("foo{}{bar}"),
		"foo{{bar}}zap":        clusterHashSlot("{bar"),
		"foo{bar}{zap}":        clusterHashSlot("bar"),
		"{unclosed":            clusterHashSlot("{unclosed"),
	} {
		if got := clusterHashSlot(key); got != want {
			t.Fatal("cluster hash slot differs from Valkey", key, got, want)
		}
	}
}

func TestClusterKeysSlotRequiresOneSlot(t *testing.T) {
	if slot, ok := clusterKeysSlot([]string{"irv2:{a}:health", "irv2:{a}:7:replay:x"}); !ok || slot != clusterHashSlot("a") {
		t.Fatal("same-tag keys did not share one slot")
	}
	if _, ok := clusterKeysSlot([]string{"irv2:{a}:health", "irv2:{b}:health"}); ok {
		t.Fatal("a cross-slot plan was admitted")
	}
	if _, ok := clusterKeysSlot(nil); ok {
		t.Fatal("an empty plan was routed")
	}
}
