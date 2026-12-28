//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// assertDefiniteDenial requires the pre-check refusal: ErrDenied, no
// principal, NotCommitted and NotDebited, with no claimed command.
func assertDefiniteDenial(t *testing.T, x archiveFixture, name string, out apikey.AtomicVerificationResult, err error) {
	t.Helper()
	if !errors.Is(err, apikey.ErrDenied) || out.Result != nil || out.Outcome != identity.CommitOutcomeNotCommitted || out.State != apikey.VerificationAttemptNotDebited {
		t.Fatalf("%s: got %T %v outcome %v state %v, want a definite NotCommitted denial", name, err, err, out.Outcome, out.State)
	}
}

func commandRows(t *testing.T, x archiveFixture, attempt apikey.VerificationAttemptID) int {
	t.Helper()
	var n int
	if err := x.native.pool.Raw().QueryRow(x.native.ctx, `SELECT count(*) FROM identity_api_keys.command_effects WHERE command_id=$1`, string(attempt)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// An archived organization's key is refused definitely before its attempt
// is claimed, for a fresh attempt and for a retry of an attempt the archive
// interrupted between the pre-check and Work.
func TestOrganizationArchiveRefusesVerificationDefinitely(t *testing.T) {
	x := setupOrganizationArchive(t)
	_, request := x.issueUsable(t, "precheck")
	request.AttemptID = apikey.VerificationAttemptID(commandID(t))
	if out, err := x.primary.VerifyAndConsume(x.native.ctx, request); err != nil || out.Result == nil {
		t.Fatal("active organization key did not verify", err)
	}

	raced := request
	raced.AttemptID = apikey.VerificationAttemptID(commandID(t))
	archive := func() {
		x.permission.Store(nil)
		x.setState(t, "archived")
	}
	x.permission.Store(&archive)
	out, err := x.primary.VerifyAndConsume(x.native.ctx, raced)
	x.permission.Store(nil)
	// The in-Work fence answers the race fail-closed: a denial, unknown or
	// unavailable outcome that never commits or authenticates.
	var unknown identity.UnknownCommitError
	if out.Result != nil || out.Outcome == identity.CommitOutcomeCommitted || err == nil || !errors.Is(err, apikey.ErrDenied) && !errors.As(err, &unknown) && !errors.Is(err, identity.UnavailableError{}) {
		t.Fatalf("archive racing Work: got %T %v outcome %v, want a fail-closed non-committed answer", err, err, out.Outcome)
	}
	t.Logf("archive racing Work answered %T %v outcome %v", err, err, out.Outcome)
	if n := commandRows(t, x, raced.AttemptID); n != 0 {
		t.Fatal("archive racing Work left a committed effect", n)
	}
	out, err = x.primary.VerifyAndConsume(x.native.ctx, raced)
	assertDefiniteDenial(t, x, "retry after the race", out, err)

	fresh := request
	fresh.AttemptID = apikey.VerificationAttemptID(commandID(t))
	out, err = x.primary.VerifyAndConsume(x.native.ctx, fresh)
	assertDefiniteDenial(t, x, "fresh attempt", out, err)
	if out.Fingerprint != ([32]byte{}) || commandRows(t, x, fresh.AttemptID) != 0 {
		t.Fatal("the pre-check refusal claimed or executed the attempt")
	}
}

// A retry of an attempt that committed before the archive is not replaced
// by the pre-check refusal: it replays its original committed outcome.
func TestOrganizationArchiveKeepsCommittedOriginalReplay(t *testing.T) {
	x := setupOrganizationArchive(t)
	_, request := x.issueUsable(t, "replay")
	request.AttemptID = apikey.VerificationAttemptID(commandID(t))
	original, err := x.primary.VerifyAndConsume(x.native.ctx, request)
	if err != nil || original.Result == nil {
		t.Fatal("active organization key did not verify", err)
	}
	x.setState(t, "archived")
	replay, err := x.primary.VerifyAndConsume(x.native.ctx, request)
	t.Logf("committed replay after archive: %T %v outcome %v state %v principal %v", err, err, replay.Outcome, replay.State, replay.Result != nil)
	if replay.Outcome != identity.CommitOutcomeCommitted || replay.Fingerprint != original.Fingerprint {
		t.Fatal("committed original replay was replaced by a current refusal", err)
	}
}

// When the original's admission read fails, the pre-check must not answer:
// a committed original retried after an archive is never reported as a
// definite pre-submission denial.
func TestOrganizationArchiveFailedAdmissionReadSkipsPrecheck(t *testing.T) {
	x := setupOrganizationArchive(t)
	_, request := x.issueUsable(t, "admission-fault")
	request.AttemptID = apikey.VerificationAttemptID(commandID(t))
	original, err := x.primary.VerifyAndConsume(x.native.ctx, request)
	if err != nil || original.Result == nil {
		t.Fatal("active organization key did not verify", err)
	}
	x.setState(t, "archived")
	fault := &observationFault{failAt: 1}
	source := x.native.pool.Raw().Config().ConnConfig
	pool, err := database.Connect(x.native.ctx, database.Config{DSN: source.ConnString(), MaxConns: 1, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database = source.Database
		c.ConnConfig.DialFunc = fault.dial
		c.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		closing, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := pool.Close(closing); err != nil {
			t.Error("fault pool cleanup", err)
		}
	})
	faulting, err := apikeypg.NewOrganizationService(pool, x.config, x.credentials)
	if err != nil {
		t.Fatal(err)
	}
	out, err := faulting.VerifyAndConsume(x.native.ctx, request)
	if !fault.hit.Load() {
		t.Fatal("the admission read was never faulted")
	}
	t.Logf("committed original after archive with a failed admission read: %T %v outcome %v state %v", err, err, out.Outcome, out.State)
	if errors.Is(err, apikey.ErrDenied) && out.Outcome == identity.CommitOutcomeNotCommitted && out.Fingerprint == ([32]byte{}) {
		t.Fatal("a committed original was answered with the definite pre-submission denial")
	}
}

// Knowing a key ID without its secret discloses nothing new: a wrong secret
// on an archived organization's key answers exactly as a wrong secret on an
// active organization's key, field by field, and the right secret is then
// refused definitely.
func TestOrganizationArchivePrecheckRequiresTheSecret(t *testing.T) {
	x := setupOrganizationArchive(t)
	_, archivedKey := x.issueUsable(t, "wrong-secret-archived")
	active := x.createOrganization(t, "wrong-secret-active")
	activeKey := organizationKeyRequest(t, x, active, "wrong-secret-active")
	x.setState(t, "archived")
	wrong := func(r apikey.AtomicVerificationRequest) verificationShape {
		t.Helper()
		r.AttemptID = apikey.VerificationAttemptID(commandID(t))
		var err error
		if r.Secret, err = apikey.GenerateSecret(); err != nil {
			t.Fatal(err)
		}
		out, err := x.primary.VerifyAndConsume(x.native.ctx, r)
		if out.Result != nil {
			t.Fatal("a wrong secret verified")
		}
		return shapeOf(out, err)
	}
	if archived, live := wrong(archivedKey), wrong(activeKey); archived != live {
		t.Fatalf("a wrong secret discloses the archive: archived %+v, active %+v", archived, live)
	}
	right := archivedKey
	right.AttemptID = apikey.VerificationAttemptID(commandID(t))
	out, err := x.primary.VerifyAndConsume(x.native.ctx, right)
	assertDefiniteDenial(t, x, "proved secret", out, err)
}

// credentialHook runs once, just before the first organization credential
// read on its pool is sent.
type credentialHook struct {
	once sync.Once
	run  func()
}

var credentialMarker = []byte("FROM organization.organizations WHERE tenant_id=")

func (h *credentialHook) dial(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &credentialConn{Conn: c, hook: h}, nil
}

type credentialConn struct {
	net.Conn
	hook *credentialHook
}

func (c *credentialConn) Write(p []byte) (int, error) {
	if bytes.Contains(p, credentialMarker) {
		c.hook.once.Do(c.hook.run)
	}
	return c.Conn.Write(p)
}

// A duplicate R of attempt O reads O as absent; O then commits and the
// organization is archived before R's credential read. R must not answer
// the definite pre-submission denial for an attempt that committed.
func TestOrganizationArchivePrecheckRechecksADuplicateAttempt(t *testing.T) {
	x := setupOrganizationArchive(t)
	_, request := x.issueUsable(t, "duplicate")
	request.AttemptID = apikey.VerificationAttemptID(commandID(t))
	var original apikey.AtomicVerificationResult
	var originalErr error
	hook := &credentialHook{run: func() {
		original, originalErr = x.primary.VerifyAndConsume(x.native.ctx, request)
		x.setState(t, "archived")
	}}
	source := x.native.pool.Raw().Config().ConnConfig
	pool, err := database.Connect(x.native.ctx, database.Config{DSN: source.ConnString(), MaxConns: 2, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database = source.Database
		c.ConnConfig.DialFunc = hook.dial
		c.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		closing, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := pool.Close(closing); err != nil {
			t.Error("hook pool cleanup", err)
		}
	})
	repository, err := organizationpg.NewRepository(pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	duplicate, err := apikeypg.NewOrganizationService(pool, x.config, repository.CredentialAuthority())
	if err != nil {
		t.Fatal(err)
	}
	out, err := duplicate.VerifyAndConsume(x.native.ctx, request)
	if originalErr != nil || original.Result == nil || original.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("the interleaved original did not commit", originalErr)
	}
	if err != nil || out.Outcome != identity.CommitOutcomeCommitted || out.Fingerprint != original.Fingerprint {
		t.Fatalf("the duplicate did not replay the committed original: %T %v outcome %v", err, err, out.Outcome)
	}
}

// During an authorization outage a wrong secret answers the same for an
// archived organization's key as for an active one's: both are unavailable.
func TestOrganizationArchiveWrongSecretDuringAuthorizationOutage(t *testing.T) {
	x := setupOrganizationArchive(t)
	_, archivedKey := x.issueUsable(t, "outage-archived")
	active := x.createOrganization(t, "outage-active")
	activeKey := organizationKeyRequest(t, x, active, "outage-active")
	x.setState(t, "archived")
	x.outage.Store(true)
	defer x.outage.Store(false)
	wrong := func(r apikey.AtomicVerificationRequest) (verificationShape, error) {
		t.Helper()
		r.AttemptID = apikey.VerificationAttemptID(commandID(t))
		var err error
		if r.Secret, err = apikey.GenerateSecret(); err != nil {
			t.Fatal(err)
		}
		out, err := x.primary.VerifyAndConsume(x.native.ctx, r)
		if out.Result != nil {
			t.Fatal("a wrong secret verified")
		}
		return shapeOf(out, err), err
	}
	archived, archivedErr := wrong(archivedKey)
	live, liveErr := wrong(activeKey)
	if archived != live {
		t.Fatalf("an authorization outage discloses the archive: archived %+v, active %+v", archived, live)
	}
	var unknown identity.UnknownCommitError
	if !errors.Is(liveErr, identity.UnavailableError{}) && !errors.As(liveErr, &unknown) || errors.Is(archivedErr, apikey.ErrDenied) {
		t.Fatalf("an authorization outage answered %T %v, want an outage answer", liveErr, liveErr)
	}
}
