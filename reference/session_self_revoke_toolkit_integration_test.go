//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/jackc/pgx/v5"
)

// TestReferencePostgresSelfSessionRevoke retains its genuine signup, original
// caller and native route composition. This optional subprocess witnesses that
// same caller's toolkit use against one additional genuine sibling signin.
// Reference never imports identitytest or constructs authentication authority.
func proveReferenceSessionSelfRevokeToolkit(t *testing.T, ctx context.Context, f liveStores, config reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, server *httptest.Server, original []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	binary := os.Getenv("IDENTITYTEST_REFERENCE_SESSION_SELF_REVOKE_BINARY")
	if binary == "" {
		return
	}
	if !filepath.IsAbs(binary) || server == nil || server.Certificate() == nil || config.Session == nil || fresh == nil {
		t.Fatal("selected self-revoke toolkit requires the original Reference fixture")
	}
	attributes, err := config.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal("original self-revoke cookie policy unavailable")
	}
	selected := func(cookies []*http.Cookie) *http.Cookie {
		t.Helper()
		if len(cookies) != 1 || cookies[0] == nil || cookies[0].Name != attributes.Name || cookies[0].Raw == "" || len(cookies[0].Raw) > 9216 {
			t.Fatal("self-revoke toolkit requires one exact original native cookie line")
		}
		return cookies[0]
	}
	callerCookie := selected(original)
	targetCookies, _ := fresh()
	targetCookie := selected(targetCookies)
	browser := *client
	browser.Jar = nil
	browser.Timeout = 5 * time.Second
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	read := func(cookie *http.Cookie) (sessionhttp.GetResponse, uint64) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/v1/session/get", nil)
		if err != nil {
			t.Fatal("cannot construct original self-revoke observation")
		}
		request.Header.Set("Origin", server.URL)
		request.AddCookie(cookie)
		response, err := browser.Do(request)
		if err != nil || response == nil {
			t.Fatal("original self-revoke observation did not return HTTPS")
		}
		defer response.Body.Close()
		payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		var current sessionhttp.GetResponse
		if err != nil || len(payload) > 16384 || response.StatusCode != 200 || json.Unmarshal(payload, &current) != nil || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 ||
			len(response.Header.Values("Set-Cookie")) != 0 || len(response.Header.Values("X-CSRF-Token")) != 0 || len(response.Header.Values("Authorization")) != 0 ||
			response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("original self-revoke observation lost verified private response custody")
		}
		for _, secret := range []string{callerCookie.Value, targetCookie.Value, csrf} {
			if secret != "" && bytes.Contains(payload, []byte(secret)) {
				t.Fatal("original self-revoke observation disclosed credentials")
			}
		}
		if !current.Authenticated {
			if current.Principal != nil || current.Session != nil || len(response.Header.Values("X-Session-Version")) != 0 {
				t.Fatal("revoked target retained private session metadata")
			}
			return current, 0
		}
		version, err := strconv.ParseUint(response.Header.Get("X-Session-Version"), 10, 64)
		if err != nil || version == 0 || version == ^uint64(0) || len(response.Header.Values("X-Session-Version")) != 1 || response.Header.Get("X-Session-Version") != strconv.FormatUint(version, 10) || current.Principal == nil || current.Session == nil {
			t.Fatal("genuine original session omitted its exact native version")
		}
		return current, version
	}
	callerBefore, callerVersion := read(callerCookie)
	targetBefore, targetVersion := read(targetCookie)
	if !callerBefore.Authenticated || !targetBefore.Authenticated || callerBefore.Session.ID == targetBefore.Session.ID || !reflect.DeepEqual(callerBefore.Principal, targetBefore.Principal) {
		t.Fatal("self-revoke toolkit requires distinct genuine caller and sibling sessions")
	}
	input := struct {
		Origin, Certificate, OriginalCookie, TargetCookie, CSRF string
		CallerID, TargetID, TenantID, UserID                    string
		CallerVersion, TargetVersion                            uint64
	}{server.URL, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})), callerCookie.Raw, targetCookie.Raw, csrf,
		callerBefore.Session.ID, targetBefore.Session.ID, string(callerBefore.Principal.TenantID), string(callerBefore.Principal.UserID), callerVersion, targetVersion}
	wire, err := json.Marshal(input)
	defer clear(wire)
	if err != nil || len(wire) > 32768 {
		t.Fatal("invalid private self-revoke fixture envelope")
	}
	bounded, cancel := context.WithTimeout(ctx, 19*time.Second)
	defer cancel()
	command := exec.CommandContext(bounded, binary, "-test.run=^TestReferenceSessionSelfRevokeLoopback$", "-test.count=1", "-test.v")
	command.Env = append(os.Environ(), "IDENTITYTEST_REFERENCE_SESSION_SELF_REVOKE_STDIN=1")
	command.Stdin = bytes.NewReader(wire)
	command.WaitDelay = time.Second
	var output referenceAdminInventoryOutput
	defer clear(output.data[:])
	command.Stdout, command.Stderr = &output, io.Discard
	if err := command.Run(); err != nil || bounded.Err() != nil || output.overflow {
		t.Fatal("isolated self-revoke consumer did not complete within bounds")
	}
	stdout := output.data[:output.length]
	for _, secret := range []string{callerCookie.Value, targetCookie.Value, csrf} {
		if secret == "" || bytes.Contains(stdout, []byte(secret)) {
			t.Fatal("isolated self-revoke consumer disclosed private fixture custody")
		}
	}
	var receipt referenceSelfRevokeToolkitReceipt
	var found bool
	for line := range bytes.Lines(stdout) {
		payload, selected := bytes.CutPrefix(bytes.TrimSpace(line), []byte("identitytest self session revoke committed "))
		if !selected {
			continue
		}
		decoder := json.NewDecoder(bytes.NewReader(payload))
		decoder.DisallowUnknownFields()
		if found || len(payload) > 4096 || decoder.Decode(&receipt) != nil || decoder.Decode(new(any)) != io.EOF {
			t.Fatal("isolated self-revoke consumer returned an ambiguous native receipt")
		}
		found = true
	}
	if !found || receipt.Disposition != "revoked" || receipt.CommitOutcome != "committed" || receipt.CommandID == "" || receipt.Recovery == nil || receipt.Error != "" {
		t.Fatal("isolated self-revoke consumer omitted its original committed command")
	}
	q := receipt.Recovery
	if q.CommandID != receipt.CommandID || q.TenantID != callerBefore.Principal.TenantID || q.UserID != callerBefore.Principal.UserID || q.ActorID != identity.ActorID(q.UserID) || q.ActorKind != authorization.SubjectUser || q.OperationID != "identity.session.revoke-one" || q.RecordID != targetBefore.Session.ID {
		t.Fatal("isolated self-revoke receipt changed original owner or selected target")
	}
	callerAfter, afterVersion := read(callerCookie)
	targetAfter, _ := read(targetCookie)
	if targetAfter.Authenticated || afterVersion != callerVersion || !reflect.DeepEqual(callerBefore, callerAfter) {
		t.Fatal("external selected revoke/repeat did not isolate the target and preserve caller")
	}
	owner, err := features.Sessions()
	if err != nil {
		t.Fatal("native original-command recovery owner unavailable")
	}
	query := identity.RecoveryQuery{CommandID: q.CommandID, TenantID: q.TenantID, UserID: q.UserID, ActorID: q.ActorID, ActorKind: q.ActorKind, OperationID: q.OperationID, RecordID: q.RecordID}
	access := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Subject: authorization.Subject{ID: authorization.SubjectID(q.UserID), Kind: authorization.SubjectUser}, Tenant: authorization.TenantID(q.TenantID), Action: authorization.Action(q.OperationID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(q.UserID)}}}
	for range 2 {
		history, err := owner.RecoverSignOut(ctx, query, access)
		if err != nil || history.Outcome != identity.CommitOutcomeCommitted || history.Binding.CommandID != receipt.CommandID || history.Binding.RecordID != targetBefore.Session.ID || history.Feature == nil || history.Feature.OperationID != q.OperationID {
			t.Fatal("external self-revoke lost exact retained native target history")
		}
	}
	journal := pgx.Identifier{config.Session.Native.Execution.Repository.Schema, "session_revocations"}.Sanitize()
	var transitions, audits, events, exactVersions int64
	queryEffects := `SELECT
		(SELECT count(*) FROM ` + journal + ` j JOIN identity.commands c ON c.command_id=j.command_id WHERE j.tenant_id=$1 AND j.user_id=$2 AND j.session_id=$3 AND j.purpose='identity.session.revoke-one' AND c.purpose=j.purpose),
		(SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records a ON a.record_id=b.event_id JOIN ` + journal + ` j ON j.command_id=b.command_id WHERE j.tenant_id=$1 AND j.user_id=$2 AND j.session_id=$3 AND j.purpose='identity.session.revoke-one' AND a.outcome=$4),
		(SELECT count(*) FROM public.identity_outbox_bindings b JOIN ` + journal + ` j ON j.command_id=b.command_id WHERE j.tenant_id=$1 AND j.user_id=$2 AND j.session_id=$3 AND j.purpose='identity.session.revoke-one'),
		(SELECT count(*) FROM ` + journal + ` j WHERE j.tenant_id=$1 AND j.user_id=$2 AND j.session_id=$3 AND j.purpose='identity.session.revoke-one' AND j.before_version::text=$5 AND j.after_version::text=$6)`
	if err := f.pool.Raw().QueryRow(ctx, queryEffects, q.TenantID, string(q.UserID), q.RecordID, int64(audit.OutcomeSucceeded), strconv.FormatUint(targetVersion, 10), strconv.FormatUint(targetVersion+1, 10)).Scan(&transitions, &audits, &events, &exactVersions); err != nil || transitions != 1 || audits != 1 || events != 1 || exactVersions != 1 {
		t.Fatal("external selected revoke/repeat did not retain exactly one transition, success audit and event")
	}
	callerSettled, settledVersion := read(callerCookie)
	if settledVersion != callerVersion || !reflect.DeepEqual(callerBefore, callerSettled) {
		t.Fatal("native history observation changed surviving original caller")
	}
	t.Log("external verified HTTPS consumer passed: identitytest selected self session revoke and repeat verified")
}

type referenceSelfRevokeToolkitReceipt struct {
	Disposition   string                       `json:"disposition"`
	CommandID     identity.CommandID           `json:"commandID"`
	CommitOutcome string                       `json:"commitOutcome"`
	Recovery      *sessionhttp.SignOutRecovery `json:"recovery"`
	Error         string                       `json:"error,omitempty"`
}
