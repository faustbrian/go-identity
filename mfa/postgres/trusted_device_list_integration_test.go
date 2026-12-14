//go:build integration

package mfapostgres

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

func trustedDeviceListFixtureReader(t *testing.T, pool *database.Pool, deployment, schema string) (*TOTPListReader, *TOTPListReader) {
	t.Helper()
	base, err := newTOTPListReader(&totpEnrollmentState{pool: pool, config: TOTPEnrollmentConfig{MaximumDuration: time.Second}}, factorListSQL)
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewTrustedDeviceLookupKey(1, []byte("fixture-independent-device-list-key"))
	if err != nil {
		t.Fatal(err)
	}
	policy, err := mfa.NewTrustedDevicePolicy(30*24*time.Hour, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewTrustedDeviceTOTPCompletionIssuer(TrustedDeviceIssueConfig{Deployment: deployment, SessionSchema: schema, Policy: policy, LookupKey: key, MaximumDuration: 500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	selected, err := NewTrustedDeviceListReader(base, issuer)
	if err != nil || base.devices != nil || base.query != factorListSQL || selected.shared.config.MaximumDuration != 500*time.Millisecond || base.shared.config.MaximumDuration != time.Second {
		t.Fatal("explicit selection mutated its predecessor or extended the original budget", err)
	}
	if duplicate, err := NewTrustedDeviceListReader(selected, issuer); err == nil || duplicate != nil {
		t.Fatal("device inventory was composed twice")
	}
	return base, selected
}

func installTrustedDeviceListRecoveryFixture(t *testing.T, f *trustedDeviceRevokeStorageFixture) {
	t.Helper()
	history, err := (RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.apply(t, history[len(history)-1])
}

// These storage cases qualify filtering/decoding, not native issuance. The
// genuine recorded issuer and withdrawal are exercised by the helper below.
func TestTrustedDeviceListScopedStorageAndFailurePostgres(t *testing.T) {
	f := newTrustedDeviceRevokeStoreFixture(t)
	installTrustedDeviceListRecoveryFixture(t, f)
	chosen := insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "storage-owner", f.factor, "deployment-a", "active", 7)
	insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "storage-owner", f.factor, "deployment-a", "revoked", 11)
	insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "storage-owner", f.factor, "deployment-b", "active", 13)
	foreign := seedTrustedDeviceRevokeStoreOwner(t, f, "tenant-a", "other-user")
	insertTrustedDeviceRevokeStoreRow(t, f, "tenant-a", "other-user", foreign, "deployment-a", "active", 17)
	foreignTenant := seedTrustedDeviceRevokeStoreOwner(t, f, "tenant-b", "storage-owner")
	insertTrustedDeviceRevokeStoreRow(t, f, "tenant-b", "storage-owner", foreignTenant, "deployment-a", "active", 19)
	f.insertDevice(t, "active", "deployment-a") // Pending origin is not genuine issuance.
	base, selected := trustedDeviceListFixtureReader(t, f.pool, "deployment-a", "fixture_session")
	query := mfa.FactorListQuery{TenantID: "tenant-a", UserID: "storage-owner"}
	before := trustedDeviceRevokeStoreProtectedState(t, f)
	plain, err := base.ReadFactors(f.ctx, query)
	if err != nil || len(plain.TrustedDevices) != 0 {
		t.Fatal("unselected predecessor changed its explicit empty device profile", err)
	}
	listed, err := selected.ReadFactors(f.ctx, query)
	if err != nil || len(listed.TrustedDevices) != 1 || listed.TrustedDevices[0].ID != chosen.DeviceID || listed.TrustedDevices[0].Version != 7 || listed.TrustedDevices[0].Label != "" || !listed.TrustedDevices[0].LastUsedAt.IsZero() {
		t.Fatal("selected inventory omitted an eligible device or disclosed foreign/terminal/invented metadata", err)
	}
	listed.TrustedDevices = []mfa.TrustedDeviceProjection{}
	if !reflect.DeepEqual(listed, plain) || trustedDeviceRevokeStoreProtectedState(t, f) != before {
		t.Fatal("device listing changed factors, recovery counts or durable state")
	}
	for _, mode := range []string{"wrong-schema", "expired", "stale-factor-authority", "stale-enrollment", "revoked-factor"} {
		t.Run(mode, func(t *testing.T) {
			copy := *selected
			switch mode {
			case "wrong-schema":
				scope := *selected.devices
				scope.sessionSchema = "unselected_session"
				copy.devices = &scope
			case "expired":
				copy.query = strings.Replace(copy.query, "statement_timestamp() AS observed", "statement_timestamp()+interval '48 hours' AS observed", 1)
			default:
				// Mutate the existing owning authority in a rollback-contained
				// transaction, then execute the exact coherent inventory query.
				tx := beginTrustedDeviceRevokeStoreTx(t, f)
				statement := map[string]string{
					"stale-factor-authority": "UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id='tenant-a' AND user_id='storage-owner'",
					"stale-enrollment":       "UPDATE identity_mfa.totp_factors SET enrollment_version=enrollment_version+1 WHERE tenant_id='tenant-a' AND factor_id=$1",
					"revoked-factor":         "UPDATE identity_mfa.totp_factors SET state=3,encrypted_secret=NULL,last_step=NULL WHERE tenant_id='tenant-a' AND factor_id=$1",
				}[mode]
				args := []any{string(chosen.DeviceID)}
				if mode == "stale-factor-authority" {
					args = nil
				} else if mode == "stale-enrollment" || mode == "revoked-factor" {
					args[0] = f.factor
				}
				if _, err := tx.Exec(f.ctx, statement, args...); err != nil {
					t.Fatal("prepare rollback-contained authority withdrawal", err)
				}
				var factorVersion, factorJSON, deviceJSON string
				var active int32
				var observed time.Time
				var remaining, sets, bad, distinct int64
				if err := tx.QueryRow(f.ctx, copy.query, "tenant-a", "storage-owner", copy.devices.deployment, copy.devices.sessionSchema).Scan(&factorVersion, &active, &observed, &factorJSON, &remaining, &sets, &bad, &distinct, &deviceJSON); err != nil || deviceJSON != "[]" {
					t.Fatal("withdrawn authority retained a listed trusted device", err)
				}
				return
			}
			out, err := copy.ReadFactors(f.ctx, query)
			if err != nil || len(out.TrustedDevices) != 0 {
				t.Fatal("ineligible device remained in selected inventory", err)
			}
		})
	}
	for _, mode := range []string{"bad-version", "malformed-json", "null-json", "oversized-json", "missing-storage", "missing-authority", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			copy := *selected
			ctx := f.ctx
			q := query
			switch mode {
			case "bad-version":
				copy.query = strings.Replace(copy.query, "'Version',version)", "'Version',0)", 1)
			case "malformed-json":
				copy.query = strings.Replace(copy.query, "THEN d.value::text", "THEN 'not-json'", 1)
			case "null-json":
				copy.query = strings.Replace(copy.query, "THEN d.value::text", "THEN 'null'", 1)
			case "oversized-json":
				copy.query = strings.Replace(copy.query, "THEN d.value::text", "THEN repeat('x',65537)", 1)
			case "missing-storage":
				copy.query = strings.Replace(copy.query, "identity_mfa.trusted_devices", "identity_mfa.missing_devices", 1)
			case "missing-authority":
				q.UserID = "missing-owner"
			case "cancelled":
				var stop context.CancelFunc
				ctx, stop = context.WithCancel(ctx)
				stop()
			}
			out, err := copy.ReadFactors(ctx, q)
			if err == nil || !reflect.DeepEqual(out, mfa.FactorListSnapshot{}) || mode == "cancelled" && !errors.Is(err, context.Canceled) {
				t.Fatal("failed selected inventory exposed partial factors/devices/counts", err)
			}
		})
	}
}

// Called only after the actual protected issuer's committed/late-denied result.
// Synthetic query-load rows retain pending origins and cannot satisfy this test.
func testTrustedDeviceListGenuineIssue(t *testing.T, ctx context.Context, pool *database.Pool, phase *trustedDeviceIssuePhase, committed bool) {
	t.Helper()
	ensureNativeRecoveryStorageFixture(t, ctx, pool)
	base, selected := trustedDeviceListFixtureReader(t, pool, phase.issuer.config.Deployment, phase.issuer.config.SessionSchema)
	query := mfa.FactorListQuery{TenantID: "tenant-a", UserID: "mfa-user"}
	plain, err := base.ReadFactors(ctx, query)
	if err != nil {
		t.Fatal("read unchanged native factor/recovery inventory", err)
	}
	listed, err := selected.ReadFactors(ctx, query)
	if err != nil {
		t.Fatal("read genuine issued-device inventory", err)
	}
	var found bool
	for _, device := range listed.TrustedDevices {
		if device.ID == phase.deviceID {
			found = true
			expected := phase.issued.state.device
			if device.Version != expected.Version || !device.ExpiresAt.Equal(expected.ExpiresAt) || device.Label != "" || !device.LastUsedAt.IsZero() {
				t.Fatal("genuine device projection fabricated or changed persisted metadata")
			}
		}
	}
	if found != committed {
		t.Fatal("inventory did not follow actual native issuance commit/rollback", committed, found)
	}
	listed.TrustedDevices = []mfa.TrustedDeviceProjection{}
	if !reflect.DeepEqual(plain, listed) {
		t.Fatal("selecting native devices changed existing factors or remaining recovery codes")
	}
	if !committed {
		return
	}
	// This real native-issued record is withdrawn through the existing terminal
	// storage transition. It is not a public revocation authorization claim.
	if tag, err := pool.Raw().Exec(ctx, `UPDATE identity_mfa.trusted_devices SET state='revoked',version=version+1 WHERE tenant_id='tenant-a' AND user_id='mfa-user' AND device_id=$1 AND state='active'`, string(phase.deviceID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("withdraw exact genuine device record", err)
	}
	withdrawn, err := selected.ReadFactors(ctx, query)
	if err != nil {
		t.Fatal("read inventory after genuine record withdrawal", err)
	}
	for _, device := range withdrawn.TrustedDevices {
		if device.ID == phase.deviceID {
			t.Fatal("terminal native-issued device remained listed")
		}
	}
	withdrawn.TrustedDevices = []mfa.TrustedDeviceProjection{}
	if !reflect.DeepEqual(withdrawn, plain) {
		t.Fatal("device withdrawal changed existing factor/recovery inventory")
	}
}

// The original continuation fixture historically installs recovery after its
// issuance subtests. Device inventory consumes that same native schema earlier;
// do not create a substitute or discard the later recovery test's real rows.
func ensureNativeRecoveryStorageFixture(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	var sets, codes bool
	if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('identity_mfa.recovery_sets') IS NOT NULL,to_regclass('identity_mfa.recovery_codes') IS NOT NULL`).Scan(&sets, &codes); err != nil || sets != codes {
		t.Fatal("native recovery fixture history is unavailable or partial", err)
	}
	if sets {
		return
	}
	if _, err := pool.Raw().Exec(ctx, recoverySetSQL); err != nil {
		t.Fatal("install exact native recovery fixture history", err)
	}
}

func trustedDeviceListWire(t *testing.T, wire []byte) []mfa.TrustedDeviceProjection {
	t.Helper()
	var devices []mfa.TrustedDeviceProjection
	if err := json.Unmarshal(wire, &devices); err != nil {
		t.Fatal("decode executed safe-device result", err)
	}
	return devices
}
