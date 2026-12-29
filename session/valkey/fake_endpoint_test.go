package sessionvalkey

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeValkey is a TLS 1.3 RESP3 responder for endpoints that do not run
// cacheScript as sent: a proxy, a different server or a corrupted reply.
// Handshake commands succeed; every other command goes to reply.
type fakeValkey struct {
	endpoint string
	trust    []byte
}

func startFakeValkey(t *testing.T, reply func(command []string) string) *fakeValkey {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake valkey CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeValkey{endpoint: "rediss://localhost:" + strconv.Itoa(listener.Addr().(*net.TCPAddr).Port), trust: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var accepted []net.Conn
	closed := false
	// Cleanup closes the accepted connections too, so a client that never
	// closes its socket, such as one whose dial panicked, cannot keep a
	// server goroutine, and with it the test, waiting.
	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		closed = true
		for _, conn := range accepted {
			_ = conn.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			// A connection accepted after cleanup began is closed at once.
			mu.Lock()
			if closed {
				mu.Unlock()
				_ = conn.Close()
				return
			}
			accepted = append(accepted, conn)
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer conn.Close()
				f.serve(conn, reply)
			}()
		}
	}()
	return f
}

func (f *fakeValkey) serve(conn net.Conn, reply func([]string) string) {
	reader := bufio.NewReader(conn)
	for {
		command, ok := readCommand(reader)
		if !ok {
			return
		}
		var out string
		switch strings.ToUpper(command[0]) {
		case "HELLO":
			out = "%7\r\n+server\r\n+valkey\r\n+version\r\n+8.0.0\r\n+proto\r\n:3\r\n+id\r\n:1\r\n+mode\r\n+standalone\r\n+role\r\n+master\r\n+modules\r\n*0\r\n"
		case "CLIENT", "AUTH", "SELECT":
			out = "+OK\r\n"
		default:
			out = reply(command)
		}
		if _, err := conn.Write([]byte(out)); err != nil {
			return
		}
	}
}

func readCommand(r *bufio.Reader) ([]string, bool) {
	header, err := r.ReadString('\n')
	if err != nil || len(header) < 3 || header[0] != '*' {
		return nil, false
	}
	n, err := strconv.Atoi(strings.TrimRight(header[1:], "\r\n"))
	if err != nil || n < 1 || n > 64 {
		return nil, false
	}
	command := make([]string, 0, n)
	for range n {
		size, err := r.ReadString('\n')
		if err != nil || len(size) < 3 || size[0] != '$' {
			return nil, false
		}
		length, err := strconv.Atoi(strings.TrimRight(size[1:], "\r\n"))
		if err != nil || length < 0 || length > 1<<20 {
			return nil, false
		}
		value := make([]byte, length+2)
		if _, err := io.ReadFull(r, value); err != nil {
			return nil, false
		}
		command = append(command, string(value[:length]))
	}
	return command, true
}

func bulk(value string) string { return "$" + strconv.Itoa(len(value)) + "\r\n" + value + "\r\n" }

func array(values ...string) string {
	out := "*" + strconv.Itoa(len(values)) + "\r\n"
	for _, v := range values {
		out += bulk(v)
	}
	return out
}

// An endpoint that does not run cacheScript as sent cannot shape a reply the
// cache uses: a reply of the wrong length, an epoch or barrier of the wrong
// size, or a blob past the payload bound is unavailable.
func TestAMisshapenScriptReplyIsUnavailable(t *testing.T) {
	epoch := strings.Repeat("e", 64)
	// Control: a well-formed reply passes, so each refusal below got past the
	// handshake to the shape check.
	control := array(epoch, epoch, strings.Repeat("b", 256))
	for name, reply := range map[string]string{
		"control":        control,
		"two values":     array(epoch, epoch),
		"short epoch":    array("short", epoch, ""),
		"short barrier":  array(epoch, "short", ""),
		"oversized blob": array(epoch, epoch, strings.Repeat("b", 300)),
	} {
		t.Run(name, func(t *testing.T) {
			fake := startFakeValkey(t, func(command []string) string {
				if strings.ToUpper(command[0]) == "EVAL" {
					return reply
				}
				return "-ERR unknown command\r\n"
			})
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(fake.trust) {
				t.Fatal("invalid fake CA")
			}
			secret, err := NewSecret([]byte(strings.Repeat("p", 32)))
			if err != nil {
				t.Fatal(err)
			}
			c := &Cache{config: Config{Username: "default", Password: secret, CacheTimeout: time.Second, MaximumScopes: 8, MaximumPayloadBytes: 256}, address: strings.TrimPrefix(fake.endpoint, "rediss://"), tls: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "localhost", RootCAs: roots}}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			values, err := c.run(ctx, "read", "marker", []string{"entry"}, nil)
			if reply == control {
				if err != nil || len(values) != 3 || values[0] != epoch || len(values[2]) != 256 {
					t.Fatal("a well-formed reply was refused", err)
				}
				return
			}
			if !errors.Is(err, ErrUnavailable) || values != nil {
				t.Fatal("a misshapen script reply was used", err, values)
			}
		})
	}
}
