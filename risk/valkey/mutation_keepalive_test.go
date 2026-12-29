//go:build linux || darwin

package valkey

import (
	"context"
	"net"
	"syscall"
	"testing"
	"time"
)

// The native dialler turns TCP keep-alive off: liveness is the owner's own
// bounded operations, never kernel probes on an idle pooled connection.
func TestNativeDialDisablesKeepAlive(t *testing.T) {
	// The kernel completes the handshake into the listen backlog, so the dial
	// returns a connection without an Accept.
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	clientTLS, _ := nativeTLSFixture(t)
	credential, err := newNativeCredential("default", []byte("fixture-password"))
	if err != nil {
		t.Fatal(err)
	}
	transport, err := newNativeTransport(nativeTransportConfig{endpoint: "rediss://valkey.test:6379", tls: clientTLS, credential: credential, timeout: time.Second, poolSize: 1, topology: TopologyStandalone})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = transport.close(context.Background()) })
	conn, err := transport.dial(context.Background(), listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	raw, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var keepAlive int
	var optErr error
	if err := raw.Control(func(fd uintptr) {
		keepAlive, optErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE)
	}); err != nil || optErr != nil {
		t.Fatal(err, optErr)
	}
	if keepAlive != 0 {
		t.Fatal("the native dialler left TCP keep-alive on")
	}
}
