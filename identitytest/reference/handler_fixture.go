// Package referencetest provides test-owned HTTPS hosting for an actual composed
// Reference server. It never constructs native stores, initializes a graph,
// applies migrations, or changes the server's authentication and origin policy.
package referencetest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"reflect"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
)

// HandlerFixture reserves an exclusive HTTPS loopback origin before the caller
// configures its graph. Start accepts only an actual, validated Reference server.
// The fixture owns transport resources, not the server's stores, pool, migrations,
// workers or initialization. Independent fixtures are safe in parallel tests;
// lifecycle methods are concurrency-safe. Do not copy a HandlerFixture.
type HandlerFixture struct {
	mu       sync.Mutex
	origin   string
	listener net.Listener
	server   *http.Server
	client   *http.Client
	//glippy:ignore context/no-stored-context -- the fixture owns this setup context to bound its listener lifetime; cancellation releases the listener.
	ctx       context.Context
	cancel    context.CancelFunc
	stop      func() bool
	done      chan error
	started   bool
	closed    bool
	closeOnce sync.Once
	closeErr  error
}

// NewHandlerFixture reserves 127.0.0.1 on an ephemeral port and creates a fresh
// self-signed TLS certificate trusted only by this fixture's client. No requests
// are served until Start. Use Origin in the actual graph's network/origin
// configuration; no origin or authorization rules are rewritten by this helper.
// A live testing owner and non-nil context are required. Owner cleanup and
// context cancellation both close transport resources, including before Start.
// This helper rejects use outside a Go test binary.
func NewHandlerFixture(owner testing.TB, ctx context.Context) (*HandlerFixture, error) {
	if !testing.Testing() || owner == nil || reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil() {
		return nil, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "context"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	certificate, trust, err := fixtureCertificate()
	if err != nil {
		return nil, err
	}
	var config net.ListenConfig
	listener, err := config.Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	lifetime, cancel := context.WithCancel(ctx)
	fixture := &HandlerFixture{
		origin: "https://" + listener.Addr().String(), listener: listener,
		ctx: lifetime, cancel: cancel,
	}
	owner.Cleanup(func() {
		if err := fixture.Close(); err != nil {
			owner.Errorf("close Reference handler fixture: %v", err)
		}
	})
	jar, err := cookiejar.New(nil)
	if err != nil {
		_ = fixture.Close()
		return nil, err
	}
	fixture.client = &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13}},
		Jar:       jar, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	fixture.server = &http.Server{
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13},
		BaseContext:       func(net.Listener) context.Context { return lifetime },
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       5 * time.Second,
	}
	fixture.mu.Lock()
	fixture.stop = context.AfterFunc(lifetime, func() { _ = fixture.Close() })
	fixture.mu.Unlock()
	if err := ctx.Err(); err != nil {
		_ = fixture.Close()
		return nil, err
	}
	return fixture, nil
}

// Origin returns the reserved canonical HTTPS origin, before or after Start or
// Close. A nil or zero fixture returns an empty string.
func (f *HandlerFixture) Origin() string {
	if f == nil {
		return ""
	}
	return f.origin
}

// Start serves server.Handler without wrapping or replacing any native policy.
// Nil/zero Reference servers deny with InvalidInputError; canceled, closed,
// zero or already-started fixtures deny without acquiring another listener.
// The caller remains responsible for selected graph startup and migrations.
func (f *HandlerFixture) Start(server *reference.Server) error {
	if server == nil || server.Handler() == nil {
		return identity.InvalidInputError{Field: "reference_server"}
	}
	if f == nil {
		return identity.InvalidInputError{Field: "handler_fixture"}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.started || f.server == nil {
		return identity.UnavailableError{}
	}
	if err := f.ctx.Err(); err != nil {
		return err
	}
	f.started = true
	f.done = make(chan error, 1)
	f.server.Handler = server.Handler()
	go func() {
		f.done <- f.server.ServeTLS(f.listener, "", "")
	}()
	return nil
}

// Client returns the fixture's borrowed verified-TLS client only after Start and
// before Close; otherwise it returns nil. It has a private cookie jar, a five-
// second request timeout and does not follow redirects. Callers must close
// response bodies and must not mutate this shared client during concurrent use.
func (f *HandlerFixture) Client() *http.Client {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.started || f.closed {
		return nil
	}
	return f.client
}

// Close cancels fixture requests, closes listener/connections and idle client
// connections, and waits at most one second for the serving loop. It does not
// wait for borrowed handler callbacks or close the Reference graph. Repeated
// and concurrent closes return the same result. Nil/zero fixtures are harmless.
func (f *HandlerFixture) Close() error {
	if f == nil {
		return nil
	}
	f.closeOnce.Do(func() {
		f.mu.Lock()
		f.closed = true
		done := f.done
		f.mu.Unlock()
		if f.stop != nil {
			f.stop()
		}
		if f.cancel != nil {
			f.cancel()
		}
		if f.server != nil {
			f.closeErr = f.server.Close()
		}
		if f.listener != nil {
			if err := f.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				f.closeErr = errors.Join(f.closeErr, err)
			}
		}
		if f.client != nil {
			f.client.CloseIdleConnections()
		}
		if done != nil {
			timer := time.NewTimer(time.Second)
			defer timer.Stop()
			select {
			case err := <-done:
				if !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
					f.closeErr = errors.Join(f.closeErr, err)
				}
			case <-timer.C:
				f.closeErr = errors.Join(f.closeErr, context.DeadlineExceeded)
			}
		}
	})
	return f.closeErr
}

func fixtureCertificate() (tls.Certificate, *x509.CertPool, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "test-only Reference fixture"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	trust := x509.NewCertPool()
	trust.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}, trust, nil
}
