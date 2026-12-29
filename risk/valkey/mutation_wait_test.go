package valkey

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// waitConnection is a native connection whose server answers one WAIT with
// reply and records the timeout it was asked for.
func waitConnection(t *testing.T, reply string) (*nativeConnection, func() string) {
	t.Helper()
	clientTLS, serverTLS := nativeTLSFixture(t)
	client, server := net.Pipe()
	var mu sync.Mutex
	var asked string
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer server.Close()
		secured := tls.Server(server, serverTLS)
		request, err := readNativeRequest(bufio.NewReader(secured))
		if err != nil || len(request) != 3 || request[0] != "WAIT" {
			return
		}
		mu.Lock()
		asked = request[2]
		mu.Unlock()
		_, _ = io.WriteString(secured, reply)
	}()
	// runScript bounds every operation's socket; the same bound here keeps a
	// WAIT that is never answered from blocking the test.
	if err := client.SetDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	secured := tls.Client(client, clientTLS)
	cell := &nativeConnection{raw: client, secured: secured, reader: newBoundedResponseReader(secured)}
	t.Cleanup(func() { cell.close(); <-done })
	return cell, func() string { mu.Lock(); defer mu.Unlock(); return asked }
}

// WAIT counts only an integer acknowledgement from exactly one replica,
// not a status or error line that happens to read 1.
func TestReplicaAcknowledgementNeedsOneReplica(t *testing.T) {
	for _, reply := range []string{":0\r\n", "+1\r\n", "-1\r\n"} {
		cell, _ := waitConnection(t, reply)
		if cell.awaitReplica(time.Now().Add(time.Second)) {
			t.Fatal("a WAIT without one replica's acknowledgement was accepted", reply)
		}
	}
}

// WAIT is asked for a one-millisecond and a ten-second remainder. The
// remainder is measured when the wait starts, so each bound is tried until
// one attempt starts within the millisecond it allows.
func TestReplicaAcknowledgementTimeoutBounds(t *testing.T) {
	for name, tc := range map[string]struct {
		remainder time.Duration
		millis    string
	}{
		"one millisecond": {2 * time.Millisecond, "1"},
		"ten seconds":     {10*time.Second + time.Millisecond, "10000"},
	} {
		accepted := false
		for attempt := 0; attempt < 20 && !accepted; attempt++ {
			cell, asked := waitConnection(t, ":1\r\n")
			accepted = cell.awaitReplica(time.Now().Add(tc.remainder-time.Microsecond)) && asked() == tc.millis
		}
		if !accepted {
			t.Fatal("WAIT was refused at its timeout bound", name)
		}
	}
}
