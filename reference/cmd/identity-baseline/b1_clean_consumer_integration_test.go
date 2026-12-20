//go:build integration && cleanconsumer

package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	database "github.com/faustbrian/go-postgres"
)

// The consumer is the ordinary published command, built outside this checkout
// with GOWORK=off. Only provider IO is controlled; the graph, migrations,
// delivery worker, verification and session authorities are native owners.
func TestBaselineB1CleanConsumer(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	binary := os.Getenv("IDENTITY_B1_CONSUMER_BINARY")
	if !filepath.IsAbs(binary) || filepath.Clean(binary) != binary {
		t.Fatal("explicit clean-consumer baseline executable required; see examples/b1")
	}
	dsn, _ := baselineTestDatabase(t, ctx)
	consumerDirectory := t.TempDir()
	directory := filepath.Join(consumerDirectory, "private")
	invoke := func(operation string, arguments ...string) []byte {
		t.Helper()
		command := exec.CommandContext(ctx, binary, append([]string{operation, "--local-capture", "--directory", directory}, arguments...)...)
		command.Dir = consumerDirectory
		command.WaitDelay = 2 * time.Second
		var output bytes.Buffer
		command.Stdout, command.Stderr = &output, &output
		if err := command.Start(); err != nil {
			t.Fatalf("clean consumer %s did not start", operation)
		}
		t.Logf("clean consumer %s PID %d", operation, command.Process.Pid)
		if err := command.Wait(); err != nil {
			t.Fatalf("clean consumer %s failed: %v", operation, err)
		}
		return output.Bytes()
	}
	invoke("init")
	secrets, err := loadCredentials(directory, time.Now())
	if err != nil {
		t.Fatal("consumer-generated private configuration unavailable")
	}
	dsnPath := filepath.Join(consumerDirectory, "postgres.dsn")
	if err := os.WriteFile(dsnPath, []byte(dsn), 0600); err != nil {
		t.Fatal("owned database configuration unavailable")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal("owned HTTPS listener unavailable")
	}
	defer listener.Close()
	origin := "https://" + listener.Addr().String()
	invoke("migrate", "--dsn-file", dsnPath, "--origin", origin)

	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		validRangeRequest := r.Method == http.MethodGet &&
			r.Host == "api.pwnedpasswords.com" &&
			strings.HasPrefix(r.URL.Path, "/range/") && r.URL.RawQuery == ""
		privateHeaders := r.Header.Get("Add-Padding") == "true" &&
			r.Header.Get("Authorization") == "" && r.Header.Get("Cookie") == ""
		if !validRangeRequest || !privateHeaders || r.ContentLength > 0 {
			t.Error("provider request violated password privacy")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, strings.Repeat("0", 35)+":0\r\n")
	}))
	defer provider.Close()
	outbound := provider.Client().Transport.(*http.Transport).Clone()
	outbound.TLSClientConfig.ServerName = "example.com"
	outbound.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, provider.Listener.Addr().String())
	}
	defer outbound.CloseIdleConnections()
	pool, err := database.New(ctx, database.Config{DSN: dsn, MaxConns: 4})
	if err != nil {
		t.Fatal("owned PostgreSQL pool unavailable")
	}
	defer func() {
		bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := pool.Close(bounded); err != nil {
			t.Error("owned PostgreSQL pool did not close")
		}
	}()
	mailbox, err := openLocalMailbox(directory)
	if err != nil {
		t.Fatal("consumer mailbox unavailable")
	}
	defer func() {
		if err := mailbox.Close(); err != nil {
			t.Error("consumer mailbox did not close")
		}
	}()
	options, err := parseOptions([]string{"serve", "--local-capture", "--directory", directory, "--dsn-file", dsnPath, "--origin", origin})
	if err != nil {
		t.Fatal("baseline selection unavailable")
	}
	graph, err := composeBaseline(ctx, options, secrets, pool, mailbox, outbound)
	if err != nil {
		t.Fatal("native baseline graph unavailable", err)
	}
	defer func() {
		bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := graph.close(bounded); err != nil {
			t.Error("native baseline graph did not close")
		}
	}()
	if err := graph.features.Initialize(ctx); err != nil || !graph.server.Readiness(ctx).Ready {
		t.Fatal("migrated baseline did not initialize", err)
	}
	serving, stop := context.WithCancel(ctx)
	defer stop()
	completed := make(chan error, 1)
	go func() {
		completed <- serveBaselineOnListener(serving, graph, options, secrets, io.Discard, listener)
	}()
	defer func() {
		stop()
		select {
		case err := <-completed:
			if err != nil {
				t.Error("baseline did not shut down cleanly")
			}
		case <-time.After(6 * time.Second):
			t.Error("baseline did not drain its workers")
		}
	}()
	output := invoke("exercise", "--origin", origin)
	const expected = "baseline passed: registration -> captured verification -> verification -> password signin -> authenticated session -> logout -> original session denied\n"
	if string(output) != expected {
		t.Fatal("clean consumer did not complete B1 and its denial assertions")
	}
}
