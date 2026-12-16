//go:build integration

package postgres

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

type resetDeviceStorageControl struct {
	device mfa.TrustedDevice
	token  session.Token
	origin identity.CommandID
	before string
	reset  bool
}

func (c resetDeviceStorageControl) matches(m mfapg.TrustedDeviceCompletionMetadata) bool {
	return m.Device.ID == c.device.ID && m.Device.SubjectID == c.device.SubjectID &&
		m.Device.Version == c.device.Version && m.Device.ExpiresAt.Equal(c.device.ExpiresAt) &&
		m.OriginCommandID == c.origin
}

type resetDeviceStorageFixture struct {
	tenant   identity.TenantID
	reader   *mfapg.TrustedDeviceCompletion
	controls []resetDeviceStorageControl
	count    int
}

// seedAdminMFAResetTrustedDeviceFixture is an explicit trusted STORAGE-origin
// fixture, matching native device storage tests. It does not rerun public TOTP
// verification/device issuance, mint a session or fabricate a coordinator
// receipt. The original command rows below are disclosed storage eligibility
// parents, not proof of authentication. The reset itself must be the genuine
// root-owned whole-reset transaction. No self-service revoke attribution is set.
func seedAdminMFAResetTrustedDeviceFixture(t *testing.T, ctx context.Context, pool *database.Pool, sessionSchema string, intent mfa.AdminMFAResetIntent, targetFactor mfa.FactorID, otherUser identity.UserID, otherFactor mfa.FactorID) *resetDeviceStorageFixture {
	t.Helper()
	i := intent.Spec()
	if intent.Validate() != nil || otherUser == i.UserID || !validSchema(sessionSchema) {
		t.Fatal("exact reset target and unrelated native owner required")
	}
	lookupKey, err := session.NewTrustedDeviceLookupKey(1, []byte("admin-reset-storage-device-key-only"))
	if err != nil {
		t.Fatal(err)
	}
	policy, err := mfa.NewTrustedDevicePolicy(24*time.Hour, 12*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := mfapg.NewTrustedDeviceCompletion(mfapg.TrustedDeviceCompletionConfig{Deployment: "admin-reset-device-storage-fixture", SessionSchema: sessionSchema, Policy: policy, LookupKeys: map[uint32]session.TrustedDeviceLookupKey{1: lookupKey}, CurrentKeyVersion: 1, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	f := &resetDeviceStorageFixture{tenant: i.TenantID, reader: reader}
	factors, err := mfapg.NewTOTPSessionFactorReader(pool, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	newID := func() identity.CommandID {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	for index, user := range []identity.UserID{i.UserID, otherUser} {
		factorID := targetFactor
		if index == 1 {
			factorID = otherFactor
		}
		factor, err := factors.Read(ctx, i.TenantID, user, string(factorID))
		if err != nil || index == 0 && factor.AuthorityVersion != i.ExpectedAuthorityVersion {
			t.Fatal("existing exact active native TOTP owner required", err)
		}
		id, origin, primary, continuation := newID(), newID(), newID(), newID()
		raw := mustCommandBytes(t, origin)
		// Same disclosed committed-row storage seam as the native device
		// owner tests; never reused as a public command result or reset receipt.
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,'identity.mfa.totp-verify',decode(repeat('01',32),'hex'),1,decode('01','hex'))`, raw, string(i.TenantID)); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,'identity.mfa.totp-verify')`, raw, string(i.TenantID)); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET state='committed',generation=1,attempt=1,lease_owner=$1,lease_until=now(),heartbeat_at=now(),created_at=now(),updated_at=now(),result_version=1,terminal_class='committed',result=decode('01','hex'),terminal_at=now() WHERE command_id=$1 AND tenant_id=$2 AND purpose='identity.mfa.totp-verify'`, raw, string(i.TenantID)); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC().Truncate(time.Microsecond)
		device, err := mfa.NewTrustedDevice(mfa.TrustedDeviceID(id), identity.SubjectID(user), now.Add(23*time.Hour), 3)
		if err != nil {
			t.Fatal(err)
		}
		token, err := session.NewToken(32)
		if err != nil {
			t.Fatal(err)
		}
		lookup, err := token.DigestForTrustedDevice(lookupKey, session.TrustedDeviceLookupScope{Deployment: "admin-reset-device-storage-fixture", TenantID: i.TenantID, UserID: user})
		if err != nil {
			t.Fatal(err)
		}
		version, digest := lookup.Bindings()
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_mfa.trusted_devices(
tenant_id,user_id,device_id,deployment,state,version,digest_version,digest,issued_at,expires_at,
factor_id,enrollment_version,factor_authority_version,issuing_command_id,issuing_purpose,
primary_command_id,continuation_id,continuation_scope_digest,continuation_version,
session_schema,session_id,session_version,family_id,family_version,session_digest_version,session_digest,session_authority)
VALUES($1,$2,$3,'admin-reset-device-storage-fixture','active',3,$4,$5,$6,$7,$8,$9::numeric,$10::numeric,$11,'identity.mfa.totp-verify',$12,$13,$5,1,$14,$3,1,$3,1,$4,$5,'{}'::jsonb)`, string(i.TenantID), string(user), string(id), int64(version), digest[:], now.Add(-time.Hour), device.ExpiresAt, string(factorID), strconv.FormatUint(factor.EnrollmentVersion, 10), strconv.FormatUint(factor.AuthorityVersion, 10), raw, string(primary), string(continuation), sessionSchema); err != nil {
			t.Fatal("seed constrained native trusted storage-origin device", err)
		}
		control := resetDeviceStorageControl{device: device, token: token, origin: origin, reset: index == 0}
		control.before = readResetDeviceImmutableSnapshot(t, ctx, pool, i.TenantID, device)
		metadata, err := reader.ReadTrustedDeviceCompletion(ctx, pool, i.TenantID, user, token)
		if err != nil || !control.matches(metadata) {
			t.Fatal("native storage-origin device metadata must be eligible before reset", err)
		}
		f.controls = append(f.controls, control)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_mfa.trusted_devices WHERE tenant_id=$1`, string(i.TenantID)).Scan(&f.count); err != nil {
		t.Fatal(err)
	}
	return f
}

func readResetDeviceImmutableSnapshot(t *testing.T, ctx context.Context, pool *database.Pool, tenant identity.TenantID, device mfa.TrustedDevice) string {
	t.Helper()
	var payload string
	if err := pool.Raw().QueryRow(ctx, `SELECT (to_jsonb(d)-'state'-'version')::text FROM identity_mfa.trusted_devices d WHERE tenant_id=$1 AND user_id=$2 AND device_id=$3`, string(tenant), string(device.SubjectID), string(device.ID)).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	return payload
}

// assertAfterReset runs after genuine Execute and after reconstructed replay.
// It proves the exact device row changes in that transaction, not hardware
// erasure, public issuance, authenticated device completion or recovery delivery.
func (f *resetDeviceStorageFixture) assertAfterReset(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	var count int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_mfa.trusted_devices WHERE tenant_id=$1`, string(f.tenant)).Scan(&count); err != nil || count != f.count {
		t.Fatal("reset minted or removed a device record", err)
	}
	for _, control := range f.controls {
		var state, version string
		var absentAttribution bool
		if err := pool.Raw().QueryRow(ctx, `SELECT state,version::text,num_nonnulls(revoked_command_id,revoked_purpose,revoked_at,revocation_authority_version)=0 FROM identity_mfa.trusted_devices WHERE tenant_id=$1 AND user_id=$2 AND device_id=$3`, string(f.tenant), string(control.device.SubjectID), string(control.device.ID)).Scan(&state, &version, &absentAttribution); err != nil {
			t.Fatal(err)
		}
		wantState, wantVersion := "active", "3"
		if control.reset {
			wantState, wantVersion = "revoked", "4"
		}
		if state != wantState || version != wantVersion || !absentAttribution || readResetDeviceImmutableSnapshot(t, ctx, pool, f.tenant, control.device) != control.before {
			t.Fatal("reset split exact device transition, changed unrelated owner or invented self-service attribution")
		}
		metadata, err := f.reader.ReadTrustedDeviceCompletion(ctx, pool, f.tenant, identity.UserID(control.device.SubjectID), control.token)
		if control.reset {
			var forbidden identity.ForbiddenError
			if !errors.As(err, &forbidden) || metadata.Device != (mfa.TrustedDevice{}) {
				t.Fatal("revoked target retained metadata eligibility")
			}
		} else if err != nil || !control.matches(metadata) {
			t.Fatal("unrelated owner's storage-origin device lost native eligibility", err)
		}
	}
}

func (f *resetDeviceStorageFixture) cleanup(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	for _, control := range f.controls {
		if _, err := pool.Raw().Exec(ctx, `DELETE FROM identity_mfa.trusted_devices WHERE tenant_id=$1 AND user_id=$2 AND device_id=$3`, string(f.tenant), string(control.device.SubjectID), string(control.device.ID)); err != nil {
			t.Error(err)
		}
		// Origin claims are retained by the disposable parent fixture's native
		// journal; this helper does not rewrite/delete immutable command history.
	}
}
