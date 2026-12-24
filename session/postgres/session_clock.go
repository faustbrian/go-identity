package postgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// beyondObservationCeiling reports whether an observation deadline until lies
// further past now than an observation allows. The deadline is at most 20s
// after a read start taken on the application clock, and now may be database
// time trailing that clock: the ceiling is a not-before check on the read
// start, which may lead now by identity.MaximumStampLead.
func beyondObservationCeiling(until, now time.Time) bool {
	return until.After(now.Add(20*time.Second + identity.MaximumStampLead))
}

// stampedAhead reports whether stamp, written on another clock, leads now
// further than identity.MaximumStampLead allows, or either time is zero.
func stampedAhead(now, stamp time.Time) bool {
	_, err := identity.DeadlineInstant(now, stamp)
	return err != nil
}

// acceptedCustody is an admission or preparation that validates itself on the
// clock of the service that accepted it.
type acceptedCustody interface{ Validate() error }

// custodyAcross validates custody on the clock that accepted it and judges
// each of its sessions against now, which may be database time trailing that
// clock. Windows the caller keeps on now stay with the caller.
func custodyAcross(custody acceptedCustody, now time.Time, sessions ...session.Session) error {
	if err := custody.Validate(); err != nil {
		return err
	}
	for _, s := range sessions {
		if _, err := s.LifetimeAcross(now); err != nil {
			return err
		}
	}
	return nil
}

// admittedAcross is custodyAcross for one admitted Get result.
func admittedAcross(observed session.GetResult, now time.Time) error {
	return custodyAcross(observed, now, observed.Session)
}

// preparedAcross is custodyAcross for both original admissions of a
// session-set preparation.
func preparedAcross(prepared session.SessionSetTransition, now time.Time) error {
	return custodyAcross(prepared, now, prepared.Caller(), prepared.Target())
}

// bearerSourceAcross is custodyAcross for a prepared bearer issuance source.
func bearerSourceAcross(source session.BearerIssuanceSource, now time.Time) error {
	spec, err := source.Bindings()
	if err != nil {
		return err
	}
	return custodyAcross(source, now, spec.Session)
}

// transferSourceAcross is custodyAcross for a prepared session transfer source.
func transferSourceAcross(source session.SessionTransferSource, now time.Time) error {
	spec, err := source.Bindings()
	if err != nil {
		return err
	}
	return custodyAcross(source, now, spec.Session)
}
