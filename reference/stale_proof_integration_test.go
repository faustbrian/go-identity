//go:build integration

package reference_test

import (
	"context"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// assertStaleProofSession attributes a later ProofDeniedError to the stale
// proof itself: the proof's source session is still active, so it is not a
// revoked session, and the user's identifier authority is now ahead of the
// identifier version that session (and so every proof minted from it)
// snapshotted, which is exactly what the proof gate compares.
func assertStaleProofSession(t *testing.T, ctx context.Context, f liveStores, user identity.UserID, sessionID string) {
	t.Helper()
	var state, snapshotText, currentText string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT s.state,s.record->'Authority'->'Identifier'->>'Version',u.identifier_version::text
 FROM session_store.sessions s JOIN identity.users u ON u.tenant_id=s.tenant_id AND u.user_id=s.user_id
 WHERE s.tenant_id=$1 AND s.session_id=$2 AND s.user_id=$3`, otpTenant, sessionID, string(user)).Scan(&state, &snapshotText, &currentText); err != nil {
		t.Fatal("stale proof source session", err)
	}
	snapshot, err := strconv.ParseUint(snapshotText, 10, 64)
	if err != nil {
		t.Fatal("stale proof snapshot version", snapshotText, err)
	}
	current, err := strconv.ParseUint(currentText, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if state != "active" {
		t.Fatal("the stale proof's source session is not active; a refusal would not prove the proof gate", state)
	}
	if current <= snapshot {
		t.Fatal("the identifier authority is not ahead of the proof's snapshot", snapshot, current)
	}
}

// staleProofEffects counts the user's committed commands and reads the
// identifier authority, so a refused stale proof can be shown to write nothing.
func staleProofEffects(t *testing.T, ctx context.Context, f liveStores, user identity.UserID) [2]uint64 {
	t.Helper()
	var commands uint64
	var versionText string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.commands WHERE tenant_id=$1),identifier_version::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(user)).Scan(&commands, &versionText); err != nil {
		t.Fatal(err)
	}
	version, err := strconv.ParseUint(versionText, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return [2]uint64{commands, version}
}
