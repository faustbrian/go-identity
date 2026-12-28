package apikeyvalkey

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeValkey is a TLS 1.3 RESP3 responder for transport fault rows no real
// server produces on demand: malformed or oversized INFO, a cluster node, a
// replica role, a wrong PING reply and oversized values. Handshake commands
// succeed; every other command goes to reply, keyed by its upper-case name.
type fakeValkey struct {
	endpoint string
	trust    []byte
	mu       sync.Mutex
	commands [][]string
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
	t.Cleanup(func() { _ = listener.Close(); wg.Wait() })
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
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
		f.mu.Lock()
		f.commands = append(f.commands, command)
		f.mu.Unlock()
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

// seen reports the commands received, upper-cased first word only.
func (f *fakeValkey) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	names := make([]string, len(f.commands))
	for i, command := range f.commands {
		names[i] = strings.ToUpper(command[0])
	}
	return names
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

// healthyReply answers a standalone primary.
func healthyReply(command []string) string {
	switch strings.ToUpper(command[0]) {
	case "INFO":
		if len(command) > 1 && command[1] == "cluster" {
			return bulk("# Cluster\r\ncluster_enabled:0\r\n")
		}
		return bulk("# Replication\r\nrole:master\r\nconnected_slaves:0\r\n")
	case "PING":
		return "+PONG\r\n"
	case "GETRANGE":
		return bulk("")
	case "SET":
		return "+OK\r\n"
	}
	return "-ERR unknown command\r\n"
}
