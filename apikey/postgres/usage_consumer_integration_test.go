//go:build integration

package postgres_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
)

func installUsage(t *testing.T, f nativeConsumerFixture) {
	t.Helper()
	steps, err := (apikeypg.UsageMigrationSource{Version: 7101}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	backend, err := migrationpg.New(f.db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("identity_api_key_usage")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(migrationList(steps), backend)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := runner.Up(f.ctx); err != nil || len(out.Records()) != 1 {
		t.Fatal("optional native usage migration", err)
	}
	if out, err := runner.Up(f.ctx); err != nil || len(out.Records()) != 0 {
		t.Fatal("native usage migration replay changed history", err)
	}
}

func usageKey(t *testing.T, f nativeConsumerFixture, service *apikeypg.Service) (apikey.Record, apikey.AtomicVerificationRequest) {
	t.Helper()
	if err := service.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	key, _ := identity.NewIdempotencyKey([]byte("usage-original-create"))
	issued, err := service.Create(f.ctx, apikey.CreateRequest{Authentication: f.caller, IdempotencyKey: key, Name: "bounded usage", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "192.0.2.1"})
	if err != nil {
		t.Fatal("genuine usage key issuance", err)
	}
	record, ok := issued.Record()
	if !ok {
		t.Fatal("issued usage key absent")
	}
	wire, err := issued.Reveal()
	if err != nil {
		t.Fatal("original usage key custody", err)
	}
	secret, err := apikey.ParseSecret(wire)
	if err != nil {
		t.Fatal(err)
	}
	return record, apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandID(t)), TenantID: baselineTenant, ConfigurationID: record.ConfigurationID, ConfigurationRevision: record.ConfigurationRevision, Candidate: record.ID, Secret: secret, RequiredPermissions: []string{"invoice.read"}}
}

func TestGenuineUsageObservationUsesOriginalSuccessfulWork(t *testing.T) {
	for _, specimen := range []struct {
		name     string
		interval time.Duration
	}{
		{"coalesced", time.Hour},
		{"advancing", time.Microsecond},
	} {
		t.Run(specimen.name, func(t *testing.T) {
			f := setupCreationMetadataConsumer(t)
			configuration := metadataPolicy(t, f.config, metadataConsumerPolicy{base: &baselineEvaluator{}})
			ordinary, err := apikeypg.NewService(f.pool, configuration)
			if err != nil {
				t.Fatal(err)
			}
			record, request := usageKey(t, f, ordinary)
			// Default native verification must work before the optional table exists.
			if out, err := ordinary.VerifyAndConsume(f.ctx, request); err != nil || out.Result == nil {
				t.Fatal("unselected usage changed ordinary native success", err)
			}
			installUsage(t, f)
			observer, _ := apikey.NewUsageObserver(specimen.interval)
			configuration.Usage = &observer
			service, err := apikeypg.NewService(f.pool, configuration)
			if err != nil {
				t.Fatal(err)
			}
			// Construction owns its policy copy, not a mutable caller pointer.
			observer, _ = apikey.NewUsageObserver(24 * time.Hour)
			credential := func() ([]byte, string) {
				t.Helper()
				var wire []byte
				var epoch string
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT k.record,c.authority_version::text FROM identity_api_keys.keys k JOIN identity_api_keys.configurations c USING(tenant_id,configuration_id) WHERE k.tenant_id=$1 AND k.configuration_id=$2 AND k.key_id=$3`, baselineTenant, record.ConfigurationID, string(record.ID)).Scan(&wire, &epoch); err != nil {
					t.Fatal(err)
				}
				return wire, epoch
			}
			beforeWire, beforeEpoch := credential()
			request.AttemptID = apikey.VerificationAttemptID(commandID(t))
			first, err := service.VerifyAndConsume(f.ctx, request)
			if err != nil || first.Result == nil {
				t.Fatal("selected usage changed successful native verification", err)
			}
			observed, err := service.Get(f.ctx, apikey.GetRequest{Authentication: f.caller, KeyID: record.ID})
			if err != nil || observed.Record.LastUsedAt.IsZero() || !observed.Record.LastUsedAt.Equal(first.Result.VerifiedAt) {
				t.Fatal("successful native Work did not project original last-used time", err)
			}
			usage := func() (time.Time, string) {
				t.Helper()
				var at time.Time
				var interval int64
				var generation string
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT last_used_at,minimum_interval_us,xmin::text FROM identity_api_keys.usage WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, baselineTenant, record.ConfigurationID, string(record.ID)).Scan(&at, &interval, &generation); err != nil || interval != specimen.interval.Microseconds() {
					t.Fatal("selected native usage row/interval", err)
				}
				return at, generation
			}
			originalAt, originalGeneration := usage()
			replay, replayErr := service.VerifyAndConsume(f.ctx, request)
			if replayErr != nil && !errors.Is(replayErr, apikey.ErrDenied) || replay.Outcome != first.Outcome || replay.Original != first.Original || replay.Result != nil && replay.Result.ValidUntil != first.Result.ValidUntil {
				t.Fatal("original usage replay changed outcome or renewed validity", replayErr)
			}
			if at, generation := usage(); !at.Equal(originalAt) || generation != originalGeneration {
				t.Fatal("original verification replay wrote another usage observation")
			}
			nextRequest := request
			nextRequest.AttemptID = apikey.VerificationAttemptID(commandID(t))
			next, err := service.VerifyAndConsume(f.ctx, nextRequest)
			if err != nil || next.Result == nil {
				t.Fatal("second genuine usage failed", err)
			}
			at, generation := usage()
			if specimen.interval == time.Hour {
				if !at.Equal(originalAt) || generation != originalGeneration {
					t.Fatal("repeated successful use inside its hour bound wrote usage")
				}
			} else if !at.After(originalAt) || !at.Equal(next.Result.VerifiedAt) || generation == originalGeneration {
				t.Fatal("later successful use did not monotonically advance usage")
			}
			denied := request
			denied.AttemptID = apikey.VerificationAttemptID(commandID(t))
			denied.RequiredPermissions = []string{"invoice.write"}
			if out, err := service.VerifyAndConsume(f.ctx, denied); !errors.Is(err, apikey.ErrDenied) || out.Result != nil {
				t.Fatal("denied usage acquired native authority", err)
			}
			if after, afterGeneration := usage(); !after.Equal(at) || afterGeneration != generation {
				t.Fatal("denied authentication advanced last-used metadata")
			}
			if got, err := ordinary.Get(f.ctx, apikey.GetRequest{Authentication: f.caller, KeyID: record.ID}); err != nil || !got.Record.LastUsedAt.IsZero() {
				t.Fatal("usage state broadened an unselected management reader", err)
			}
			foreign := f.caller
			foreign.TenantID = "foreign-tenant"
			if out, err := service.Get(f.ctx, apikey.GetRequest{Authentication: foreign, KeyID: record.ID}); err == nil || out.Record.ID != "" {
				t.Fatal("usage projection escaped tenant authority")
			}
			afterWire, afterEpoch := credential()
			if !bytes.Equal(beforeWire, afterWire) || beforeEpoch != afterEpoch || observed.Record.Version != record.Version || observed.Record.AuthorityVersion != record.AuthorityVersion || observed.Record.ExpiresAt != record.ExpiresAt {
				t.Fatal("usage changed credential bytes, epochs or original expiry")
			}
		})
	}
}
