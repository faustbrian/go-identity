package valkey

import (
	"context"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

func TestOwnedRecoveryRestoresMissingRootsFromOriginalHistory(t *testing.T) {
	for _, missing := range []int{1, 4} {
		t.Run(strconv.Itoa(missing), func(t *testing.T) {
			layout, plan, lease, history, _, reader, native, verifier := ownedHistoryFixture(t)
			facts, err := reader.History(context.Background(), lease, history)
			if err != nil {
				t.Fatal(err)
			}
			db := newScriptDB()
			db.now = facts.PreparedAt.UnixMicro()
			transport, _ := nativeFixture(t, func(request []string) string {
				n, err := strconv.Atoi(request[2])
				if err != nil {
					return "-invalid\r\n"
				}
				reply, err := db.executeScript(request[1], request[3:3+n], request[3+n:])
				if err != nil {
					return "-invalid\r\n"
				}
				return nativeArray(reply)
			})
			owner, err := newOwnedRecovery(layout, transport, native)
			if err != nil {
				t.Fatal(err)
			}
			if err := owner.fence(context.Background(), lease, risk.VelocityLease{}); err != nil {
				t.Fatal(err)
			}
			if _, err := owner.restore(context.Background(), lease, history); err != nil {
				t.Fatal(err)
			}
			original, expiries := cloneScriptStrings(db.strings), cloneScriptExpiry(db.expiry)
			for i := range missing {
				root := plan.keys[2+capacityProbeCount+i*2+1]
				delete(db.strings, root)
				delete(db.expiry, root)
			}
			ack, err := owner.restore(context.Background(), lease, history)
			if err != nil {
				t.Fatal("original committed history cannot reconcile root-only loss", err)
			}
			if applied, err := verifier.Applied(context.Background(), lease, ack); err != nil || applied.ID != facts.ID || applied.Position != facts.Position {
				t.Fatal("restoration lost original history acknowledgement", err)
			}
			if !reflect.DeepEqual(original, db.strings) || !reflect.DeepEqual(expiries, db.expiry) {
				t.Fatal("root-only recovery changed count, replay or original expiries")
			}
			writes := db.writes
			if _, err := owner.restore(context.Background(), lease, history); err != nil || writes != db.writes {
				t.Fatal("reconciled retry debited or renewed native state", err)
			}
			if got := db.run(t, plan); got[0] != "unavailable" {
				t.Fatal("root repair published traffic health")
			}
		})
	}
}

func TestNativeRecoveryMissingRootPreservesExpiryAndRejectsConflictingAliases(t *testing.T) {
	for _, state := range []string{"expired", "foreign-root", "conflicting-alias", "root-is-alias"} {
		t.Run(state, func(t *testing.T) {
			db := newScriptDB()
			plan := scriptPlan(t, "root-loss", 9, 8)
			plan.window = time.Microsecond
			db.strings[plan.keys[0]] = confirmedHealthFixture(plan, db.now)
			original := db.run(t, plan)
			alias, root := plan.keys[2+capacityProbeCount], plan.keys[3+capacityProbeCount]
			delete(db.strings, root)
			delete(db.expiry, root)
			switch state {
			case "expired":
				db.now++ // Logical expiry, before rounded physical alias expiry.
			case "foreign-root":
				db.strings[alias] = "foreign|alias"
			case "conflicting-alias":
				otherRoot := plan.keys[5+capacityProbeCount]
				db.strings[alias] = otherRoot + "|alias"
			case "root-is-alias":
				db.strings[root] = root + "|alias"
			}
			marker := recoveryMarker(plan, "1", strings.Repeat("a", 32), db.now+1000000)
			db.strings[plan.keys[0]] = marker
			before, expiries, writes := cloneScriptStrings(db.strings), cloneScriptExpiry(db.expiry), db.writes
			got := runRecoveryScript(t, db, recoveryReplayScript, plan.keys, replayArguments(plan, marker, original))
			want := "unavailable"
			if state == "expired" {
				want = "restored"
			}
			if got[0] != want || writes != db.writes || !reflect.DeepEqual(before, db.strings) || !reflect.DeepEqual(expiries, db.expiry) {
				t.Fatal("root-only recovery resurrected expiry or accepted conflicting state", got)
			}
		})
	}
}
