//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

// The existing migration fixture owns the populated database and pool. Each
// projection rolls back; primaryStoredRow exercises structural storage reads,
// not authentication, current device authority or session issuance.
func testTrustedDevicePrimaryRecord(t *testing.T, ctx context.Context, pool *database.Pool, wantStored bool) {
	for _, profile := range []struct {
		name               string
		withCSRF           bool
		deviceVersion      uint64
		nanosecondBoundary bool
	}{
		{name: "without CSRF", deviceVersion: 11},
		{name: "with CSRF", withCSRF: true, deviceVersion: 12},
		{name: "nanosecond boundary with CSRF", withCSRF: true, deviceVersion: 13, nanosecondBoundary: true},
	} {
		t.Run(profile.name, func(t *testing.T) {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)

			original := trustedDeviceRecordFixture(t, profile.withCSRF)
			spec, err := original.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			wantDevice, err := original.TrustedDeviceAuthentication().Bindings()
			if err != nil {
				t.Fatal(err)
			}
			wantDevice.DeviceVersion = profile.deviceVersion
			if profile.nanosecondBoundary {
				wantDevice.ValidUntil = spec.IssuedAt.Add(time.Nanosecond)
			}
			device, err := session.NewTrustedDeviceAuthentication(wantDevice)
			if err != nil {
				t.Fatal(err)
			}
			if profile.withCSRF {
				original, err = session.NewSessionWithTrustedDeviceAndCSRF(spec, device, original.CSRFState())
			} else {
				original, err = session.NewSessionWithTrustedDevice(spec, device)
			}
			if err != nil {
				t.Fatal(err)
			}
			payload, expiry, err := encodeRecord(original)
			if err != nil {
				t.Fatal(err)
			}
			tag, err := tx.Exec(ctx, `UPDATE session_store.sessions SET record=$1::jsonb,expires_at=$2 WHERE tenant_id='tenant-a' AND session_id='session-a'`, payload, expiry)
			if !wantStored {
				var rejected *pgconn.PgError
				if !errors.As(err, &rejected) || rejected.Code != "23514" ||
					(rejected.ConstraintName != "session_record_binding_v6" && rejected.ConstraintName != "session_credential_continuation_v3") {
					t.Fatal("pre-cutover legacy constraints did not reject the valid new profile", err)
				}
				return
			}
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatal("complete trusted-device profile cannot persist under the installed record constraints", err)
			}

			var row primaryStoredRow
			err = row.scan(tx.QueryRow(ctx, `SELECT s.record::text,s.state,f.state,f.version::text,s.expires_at,s.tenant_id,s.session_id,s.user_id,s.family_id,s.version::text,s.family_version::text,s.digest_version,s.digest
 FROM session_store.sessions s JOIN session_store.families f USING(tenant_id,family_id,user_id)
 WHERE s.tenant_id='tenant-a' AND s.session_id='session-a'`))
			if err != nil {
				t.Fatal("stored trusted-device projection could not be read", err)
			}
			stored, err := row.decode(spec.TenantID, spec.SessionID, &spec.Lookup)
			if err != nil {
				t.Fatal("JSONB trusted-device projection failed native structural reconstruction", err)
			}
			restored := stored.Session
			gotSpec, err := restored.Bindings()
			if err != nil || gotSpec.Authentication != spec.Authentication || gotSpec.Authentication.Kind != session.AuthenticationTrustedDevice {
				t.Fatal("JSONB storage changed the original password primary or authentication kind", err)
			}
			gotDevice, err := restored.TrustedDeviceAuthentication().Bindings()
			if err != nil || gotDevice != wantDevice {
				t.Fatal("JSONB storage changed device, factor or continuation provenance", err)
			}
			wantCSRF, _ := original.CSRFState().Bindings()
			gotCSRF, _ := restored.CSRFState().Bindings()
			if gotCSRF != wantCSRF || restored.MFAAuthentication() != (session.MFAAuthentication{}) {
				t.Fatal("JSONB storage lost synchronizer state or fabricated fresh MFA")
			}
			for _, now := range []time.Time{spec.IssuedAt.Add(time.Second), wantDevice.ValidUntil.Add(time.Second)} {
				wantLifetime, err := spec.Remember.Evaluate(now, spec.IssuedAt, spec.LastActivityAt, spec.Authentication.Proof.IssuedAt)
				if err != nil {
					t.Fatal(err)
				}
				wantLifetime.Fresh = false
				gotLifetime, err := restored.Lifetime(now)
				if err != nil || gotLifetime != wantLifetime {
					t.Fatal("JSONB reconstruction changed ordinary lifetime or conferred freshness", err)
				}
			}
			reencoded, restoredExpiry, err := encodeRecord(restored)
			if err != nil || !bytes.Equal(reencoded, payload) || restoredExpiry != expiry || row.expiry != expiry {
				t.Fatal("JSONB reconstruction changed the complete record or original stored expiry", err)
			}
		})
	}
}
