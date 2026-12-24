package email_test

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// A verification is stamped on database time and the address query reads the
// application clock. A database clock leading the application by up to
// identity.MaximumStampLead still lists the addresses; one trailing it is the
// ordinary case. TestAddressQueriesRejectMalformedPrimaryPartitions keeps the
// refusal beyond the lead.
func TestAddressQueriesAcrossClocks(t *testing.T) {
	for _, tc := range []struct {
		name string
		lead time.Duration
	}{
		{"database leading the application by 2s", 2 * time.Second},
		{"database leading the application by 100ms", 100 * time.Millisecond},
		{"database trailing the application by 100ms", -100 * time.Millisecond},
		{"database trailing the application by 2s", -2 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, repo, _, request := addressQueryFixture(t)
			repo.state.Verifications[0].VerifiedAt = (addressQueryClock{}).Now().Add(tc.lead)
			out, err := s.AddressList(context.Background(), request)
			if err != nil || len(out.Addresses) == 0 {
				t.Fatal("address list refused a verification stamped on the database clock", tc.lead, err)
			}
		})
	}
	if identity.MaximumStampLead <= 2*time.Second {
		t.Fatal("the leading case no longer lies inside the maximum stamp lead")
	}
}
