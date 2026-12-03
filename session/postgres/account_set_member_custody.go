package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/faustbrian/go-identity/session"
)

// AccountSetMemberCustody is credential-free metadata for one original
// browser member's retained slot. Session is the original primary record, not
// a reusable admission or authentication grant. ExpiresAt is the container's
// unchanged absolute expiry. AdmissionExpiresAt is the original primary
// read's exclusive acceptance deadline, not a new lifetime for either owner.
type AccountSetMemberCustody struct {
	Set                session.SessionSet
	Session            session.Session
	Slot               uint8
	ExpiresAt          time.Time
	AdmissionExpiresAt time.Time
}

func (AccountSetMemberCustody) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("postgres.AccountSetMemberCustody(redacted)"))
}

// ReadMemberCustody recovers an original browser's immutable member slot after
// lost enrollment delivery. It authenticates exact container custody through
// ReadContainer and independently reads the named original ordinary cookie and
// its matching stored synchronizer. Neither the active locator nor a historical
// receipt substitutes for either credential. It uses no cache or fallback and
// changes no state, credentials, deadlines or lifetimes.
//
// The reads share the executor's existing bounded request duration and borrow
// its primary pool. The original admission and container expiry must still be
// valid at the final observed clock. All failures return zero metadata; absent
// or mismatched custody returns ErrSessionSetForbidden. Invalid inputs and
// operational failures retain the native owners' error classifications.
func (e *AccountSetExecutor) ReadMemberCustody(ctx context.Context, browser AccountSetBrowser, expectedSessionID string, original AccountSetMemberRequest) (out AccountSetMemberCustody, err error) {
	defer func() {
		if recover() != nil {
			out, err = AccountSetMemberCustody{}, session.ErrUnavailable
		}
	}()
	if e == nil || e.pool == nil || e.pool.Raw() == nil || !e.reader.Configured() || ctx == nil ||
		nilIssueDependency(e.config.Execution.Clock) || !scopeID(expectedSessionID) ||
		e.config.Execution.Coordinator.MaximumDuration < time.Millisecond || e.config.Execution.Coordinator.MaximumDuration > 30*time.Second {
		return AccountSetMemberCustody{}, session.ErrInvalidInput
	}

	bounded, stop := context.WithTimeout(ctx, e.config.Execution.Coordinator.MaximumDuration)
	defer stop()
	set, expiresAt, err := e.ReadContainer(bounded, browser)
	if err != nil {
		return AccountSetMemberCustody{}, err
	}
	originalAdmission, originalSpec, err := e.getMember(bounded, browser.Scope, original)
	if err != nil {
		return AccountSetMemberCustody{}, err
	}
	if originalSpec.SessionID != expectedSessionID {
		return AccountSetMemberCustody{}, session.ErrSessionSetForbidden
	}
	setSpec, err := set.Bindings()
	if err != nil {
		return AccountSetMemberCustody{}, session.ErrSessionSetForbidden
	}
	var slot uint8
	for _, member := range setSpec.Members {
		if member.SessionID == originalSpec.SessionID && member.UserID == originalSpec.UserID && member.FamilyID == originalSpec.FamilyID {
			slot = member.Slot
			break
		}
	}
	if slot == 0 {
		return AccountSetMemberCustody{}, session.ErrSessionSetForbidden
	}

	now := e.config.Execution.Clock.Now()
	if bounded.Err() != nil {
		return AccountSetMemberCustody{}, readError(bounded, bounded.Err())
	}
	if !now.Before(expiresAt) || originalAdmission.Admission.ValidateAt(now) != nil {
		return AccountSetMemberCustody{}, session.ErrSessionSetForbidden
	}
	return AccountSetMemberCustody{Set: set, Session: originalAdmission.Admission.Session, Slot: slot,
		ExpiresAt: expiresAt, AdmissionExpiresAt: originalAdmission.Admission.ValidUntil()}, nil
}
