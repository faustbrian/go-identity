package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// A SealObject caller stamps the manifest's CreatedAt on its own clock. The
// seal judges it on database time, which may trail that stamp by up to
// identity.MaximumStampLead; the expiry is never judged before database time.
func TestPrivacyWorkerSealDeadlineAcrossClocks(t *testing.T) {
	record := workerFragmentLeaseFixture(t, 2)
	database := record.LeaseUntil.Add(-30 * time.Second).Truncate(time.Microsecond)
	started := time.Now()
	for _, tc := range []struct {
		name     string
		created  time.Time
		expires  time.Time
		admitted bool
	}{
		{"database trails the creation stamp by 2s", database.Add(2 * time.Second), database.Add(time.Minute), true},
		{"database leads the creation stamp by 100ms", database.Add(-100 * time.Millisecond), database.Add(time.Minute), true},
		{"creation stamp beyond the maximum lead", database.Add(identity.MaximumStampLead + time.Microsecond), database.Add(time.Minute), false},
		{"expiry reached on database time", database.Add(-time.Second), database, false},
		{"expiry before a leading creation stamp", database.Add(2 * time.Second), database.Add(time.Second), false},
	} {
		manifest := identity.PrivacyExportSealedManifestRecordV1{CreatedAtMicroseconds: tc.created.UnixMicro(), ExpiresAtMicroseconds: tc.expires.UnixMicro()}
		_, err := privacyWorkerSealDeadline(record, manifest, database, started)
		if tc.admitted && err != nil || !tc.admitted && !errors.As(err, new(identity.ConflictError)) {
			t.Fatal(tc.name, err)
		}
	}
}
