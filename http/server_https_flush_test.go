package identityhttp_test

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// Served over HTTPS by HTTPServer, an operation that flushes through
// http.ResponseController before writing still commits under the router's
// header policy: the flush cannot commit the handler's own headers past the
// router's response guard.
func TestHTTPSServerControllerFlushCommitsUnderRouterPolicy(t *testing.T) {
	op := routerOperation(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Del("X-Content-Type-Options")
		w.Header().Set("Referrer-Policy", "unsafe-url")
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Error("controller flush failed", err)
		}
		_, _ = io.WriteString(w, "owned")
	}))
	router, _, err := identityhttp.NewRouter(routerPolicy(), []identityhttp.OperationDescriptor{op}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := identityhttp.NewHTTPServer(config(), router)
	if err != nil {
		t.Fatal(err)
	}
	certificate := httptest.NewUnstartedServer(http.NotFoundHandler())
	certificate.StartTLS()
	defer certificate.Close()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(context.Background(), tls.NewListener(raw, certificate.TLS)) }()
	defer func() {
		if err := s.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
		if err := wait(t, done); err != nil {
			t.Error(err)
		}
	}()
	<-s.Started()
	client := certificate.Client()
	defer client.CloseIdleConnections()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+raw.Addr().String()+op.Route.Path, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Host = "login.example"
	response, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || string(body) != "owned" {
		t.Fatal("the operation did not complete", response.StatusCode, string(body))
	}
	if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("a controller flush committed past the router policy over HTTPS", response.Header)
	}
}
