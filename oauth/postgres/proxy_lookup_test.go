package postgres

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestProxyLookupDigestIsExactAcrossDeploymentAndRetainedKey(t *testing.T) {
	state, key := [32]byte{1}, [32]byte{2}
	want := testProxyLookupDigest(key, 1, "production-a", "provider-a", 1, state)
	if want == ([32]byte{}) || want == state || want != testProxyLookupDigest(key, 1, "production-a", "provider-a", 1, state) {
		t.Fatal("the same native callback cannot recover its exact private lookup")
	}
	for _, changed := range [][32]byte{
		testProxyLookupDigest([32]byte{3}, 1, "production-a", "provider-a", 1, state),
		testProxyLookupDigest(key, 2, "production-a", "provider-a", 1, state),
		testProxyLookupDigest(key, 1, "production-b", "provider-a", 1, state),
		testProxyLookupDigest(key, 1, "production-a", "provider-b", 1, state),
		testProxyLookupDigest(key, 1, "production-a", "provider-a", 2, state),
		testProxyLookupDigest(key, 1, "production-a", "provider-a", 1, [32]byte{4}),
	} {
		if changed == want || changed == ([32]byte{}) {
			t.Fatal("foreign provider callback shares an original locator")
		}
	}
}

// testProxyLookupDigest returns the lookup digest for inputs that always fit.
func testProxyLookupDigest(key [32]byte, keyVersion uint32, production, provider string, providerVersion uint64, state [32]byte) [32]byte {
	digest, err := proxyLookupDigest(key, keyVersion, production, provider, providerVersion, state)
	if err != nil {
		panic(err)
	}
	return digest
}

func TestProxyLookupDigestRejectsOversizedFrameFields(t *testing.T) {
	long := strings.Repeat("a", 1<<16)
	for _, fields := range [][2]string{{long, "provider-a"}, {"production-a", long}} {
		if digest, err := proxyLookupDigest([32]byte{1}, 1, fields[0], fields[1], 1, [32]byte{2}); err == nil || digest != ([32]byte{}) {
			t.Fatal("an oversized lookup field was framed instead of rejected")
		}
	}
}

// Stored state and proxy lookup rows hold these digests, so their framing
// must never change. The vectors were computed before the checked framing.
func TestLookupDigestsMatchPersistedFraming(t *testing.T) {
	state := rpStateDigest([32]byte{7}, 3, "tenant-a", "provider-a", []byte("state-bytes"))
	proxy := testProxyLookupDigest([32]byte{9}, 2, "production-a", "provider-a", 5, [32]byte{4})
	if got := hex.EncodeToString(state[:]); got != "0073a629397c7bd3abbceef26e365ced9fbd9a16771d5c58ee0a71dfc953eb80" {
		t.Fatalf("state lookup digest framing changed: %s", got)
	}
	if got := hex.EncodeToString(proxy[:]); got != "4ee2f940a3e552fd7b3c1f39d34fe08323e00cfc71e43441a1f47bfc2ed874ae" {
		t.Fatalf("proxy lookup digest framing changed: %s", got)
	}
}
