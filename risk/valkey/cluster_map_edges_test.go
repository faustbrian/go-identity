package valkey

import (
	"strings"
	"testing"
)

func TestParseClusterMapRefusesAmbiguousMembers(t *testing.T) {
	base := clusterThreeShardNodes()
	for name, nodes := range map[string]string{
		"two roles":            strings.Replace(base, "myself,master", "master,slave", 1),
		"master of a master":   strings.Replace(base, "valkey-b.test master - ", "valkey-b.test master "+strings.Repeat("a", 40)+" ", 1),
		"master without slots": strings.Replace(base, " connected 10923-16383\n", " connected\n", 1),
	} {
		if _, ok := parseClusterMap(nodes, 3, false); ok {
			t.Fatal("an ambiguous member was admitted", name)
		}
	}
	// Every primary has its one replica, and one more replica follows a node
	// that is not in the map.
	extra := clusterReplicatedNodes() + strings.Repeat("9", 40) + " 127.0.0.1:7010@17010,valkey-x.test slave " + strings.Repeat("8", 40) + " 0 0 1 connected\n"
	if _, ok := parseClusterMap(extra, 3, true); ok {
		t.Fatal("a replica of a node outside the map was admitted")
	}
}

func TestClusterAnnouncedEndpointRequiresBusAndPort(t *testing.T) {
	for name, address := range map[string]string{
		"no bus port":    "127.0.0.1:7001,valkey-a.test",
		"no client port": "127.0.0.1@17001,valkey-a.test",
	} {
		if host, port, ok := clusterAnnouncedEndpoint(address); ok || host != "" || port != "" {
			t.Fatal("a malformed announced endpoint was accepted", name)
		}
	}
}

func TestForwardOfRefusesAShardWhoseConfigEpochFell(t *testing.T) {
	old, ok := parseClusterMap(clusterThreeShardNodes(), 3, false)
	if !ok {
		t.Fatal("fixture map refused")
	}
	fell, ok := parseClusterMap(strings.Replace(clusterThreeShardNodes(), " - 0 0 2 connected", " - 0 0 1 connected", 1), 3, false)
	if !ok {
		t.Fatal("fixture map with a lower epoch refused")
	}
	if old.forwardOf(fell) {
		t.Fatal("a map whose shard's config epoch fell was taken as forward")
	}
	if !old.forwardOf(old) {
		t.Fatal("an unchanged map was not forward of itself")
	}
}
