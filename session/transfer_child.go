package session

import "time"

// TransferredSessionPlan contains the new row identity, native-derived child
// authority scope and lookup digest. The adapter must allocate a fresh secret
// and use DigestForTransfer with this exact target before composing this plan.
// None of the child fields may come from an untrusted request.
type TransferredSessionPlan struct {
	Target                       SessionTransferTarget
	SessionID, AuthorityScopeKey string
	Lookup                       TokenDigest
}

// PlanTransferredSession prepares the response-only sibling record in the same
// family as the exact source. The sibling starts with its own version and lookup
// but preserves the owner and every other authority dimension, authentication,
// remember choice, and original issued/activity timestamps. It deliberately
// has no browser synchronizer. The source must still be freshly authenticated.
//
// This structural operation owns no proof or write. The durable owner must
// check source/target authority in the same protected Work, bind the original
// capability and separately remember the source's exact ID/version/family and
// the target. The returned record is not an issuance result or a credential.
func PlanTransferredSession(source Session, p TransferredSessionPlan, now time.Time) (Session, error) {
	if _, err := transferSourceDeadline(source, p.Target, now); err != nil {
		return Session{}, err
	}
	return transferSibling(source, p)
}

// ValidateTransferredSession compares a primary-owned child with its exact
// original source projection, without requiring the source to have signed in
// again. Both original lifetimes must still be current, each judged with
// Session.LifetimeAcross(now) because either may have been stamped on another
// clock than now's; a stamp beyond identity.MaximumStampLead is refused. This
// does not verify the stored parent/version relationship, target digest,
// database authority or an admission deadline; the caller must check those
// through the primary.
func ValidateTransferredSession(source, child Session, target SessionTransferTarget, now time.Time) error {
	for _, s := range []Session{source, child} {
		if _, err := s.LifetimeAcross(now); err != nil {
			return ErrUnauthenticated
		}
	}
	b, err := child.Bindings()
	if err != nil {
		return ErrUnauthenticated
	}
	a, err := b.Authority.Bindings()
	if err != nil {
		return ErrUnauthenticated
	}
	want, err := transferSibling(source, TransferredSessionPlan{
		Target: target, SessionID: b.SessionID, AuthorityScopeKey: a.Session.ScopeKey, Lookup: b.Lookup,
	})
	if err != nil || !sameIssuedSession(want, child) {
		return ErrUnauthenticated
	}
	return nil
}

func transferSibling(source Session, p TransferredSessionPlan) (Session, error) {
	b, a, err := transferSourceRecord(source, p.Target)
	if err != nil {
		return Session{}, err
	}
	if !authorityKey(p.SessionID, 128) || p.SessionID == b.SessionID || p.AuthorityScopeKey == a.Session.ScopeKey ||
		p.Lookup.KeyVersion == 0 || p.Lookup.Sum == ([32]byte{}) || p.Lookup.Sum == b.Lookup.Sum {
		return Session{}, ErrInvalidInput
	}
	a.Session = AuthorityBinding{ScopeKey: p.AuthorityScopeKey, Version: 1}
	b.Authority, err = NewAuthoritySnapshot(a)
	if err != nil {
		return Session{}, ErrInvalidInput
	}
	b.SessionID, b.Lookup, b.Version = p.SessionID, p.Lookup, 1
	return NewSession(b)
}
