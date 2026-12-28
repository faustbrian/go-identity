//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// observationFault drops the connection on the failAt-th query naming the
// coordinator's command observation, so that one read fails as an outage.
type observationFault struct {
	seen, failAt int32
	hit          atomic.Bool
}

var observationMarker = []byte("FROM identity.identity_command_id_claims c LEFT JOIN identity.commands j")

func (f *observationFault) dial(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &observationConn{Conn: c, fault: f}, nil
}

type observationConn struct {
	net.Conn
	fault *observationFault
}

func (c *observationConn) Write(p []byte) (int, error) {
	if bytes.Contains(p, observationMarker) && atomic.AddInt32(&c.fault.seen, 1) == c.fault.failAt {
		c.fault.hit.Store(true)
		_ = c.Conn.Close()
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

// A storage failure while observing whether a past-cutoff attempt was ever
// seen is an outage, never a definite refusal: it answers unavailable with
// no principal.
func TestRetainedObservationReadFailureIsUnavailable(t *testing.T) {
	x := setupOrganizationArchive(t)
	ctx := x.native.ctx
	_, request := x.issueUsable(t, "observe-fault")
	installRevisionMigration(t, x.native)
	var epochWire string
	if err := x.native.pool.Raw().QueryRow(ctx, `SELECT authority_version::text FROM identity_api_keys.configurations WHERE tenant_id=$1 AND configuration_id=$2`, baselineTenant, request.ConfigurationID).Scan(&epochWire); err != nil {
		t.Fatal(err)
	}
	config := x.config
	currentSpec := config.Configuration.Spec()
	currentSpec.Revision++
	var err error
	if config.Configuration, err = apikey.NewConfiguration(currentSpec); err != nil {
		t.Fatal(err)
	}
	retainedSpec := currentSpec
	retainedSpec.Revision, retainedSpec.State = request.ConfigurationRevision, apikey.ConfigurationVerifyOnly
	retained, err := apikey.NewConfiguration(retainedSpec)
	if err != nil {
		t.Fatal(err)
	}
	until := time.Now().UTC().Add(2 * time.Second).Truncate(time.Microsecond)
	config.RetainedRevision = &apikeypg.RetainedRevisionConfig{Configuration: retained, VerifyUntil: until}
	selected, err := apikeypg.NewOrganizationService(x.native.pool, config, x.credentials)
	if err != nil {
		t.Fatal(err)
	}
	var epoch uint64
	for _, c := range epochWire {
		epoch = epoch*10 + uint64(c-'0')
	}
	if err := selected.MigrateConfigurationRevision(ctx, baselineTenant, epoch); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(until) + 10*time.Millisecond)

	fault := &observationFault{failAt: 2}
	original := x.native.pool.Raw().Config().ConnConfig
	pool, err := database.Connect(ctx, database.Config{DSN: original.ConnString(), MaxConns: 1, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database = original.Database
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
	faulting, err := apikeypg.NewOrganizationService(pool, config, x.credentials)
	if err != nil {
		t.Fatal(err)
	}
	request.AttemptID = apikey.VerificationAttemptID(commandID(t))
	out, err := faulting.VerifyAndConsume(ctx, request)
	if !fault.hit.Load() {
		t.Fatal("the observation read was never faulted", fault.seen)
	}
	if !errors.Is(err, identity.UnavailableError{}) || errors.Is(err, apikey.ErrDenied) || out.Result != nil {
		t.Fatalf("observation outage answered %T %v, want unavailable", err, err)
	}
}
