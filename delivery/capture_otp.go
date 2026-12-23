package delivery

import "context"

// ClearOTP atomically removes only the seven registered native OTP-purpose
// attempts from this exact in-memory CaptureSender. Unknown, unclassified and
// non-OTP messages retain their original order and content. Selection never
// inspects rendered content. It restores only the removed capture's memory and
// attempt budget, not queue, provider, credential, challenge or server state.
//
// The count is bounded by the configured MaxAttempts (at most1024); an empty
// repeat truthfully returns0. Cancellation before the atomic mutation returns
// no effect; Close and ClearOTP serialize under the existing capture mutex.
// No files, other captures, caller snapshots or production records are touched.
func (s *CaptureSender) ClearOTP(ctx context.Context) (uint32, error) {
	if s == nil || !s.config.valid() || ctx == nil {
		return 0, ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if s.closed {
		return 0, ErrUnavailable
	}
	kept := 0
	var cleared uint32
	for i, attempt := range s.attempts {
		if attempt.MessagePurpose.IsOTP() {
			s.bytes -= capturedAttemptBytes(attempt)
			cleared++
			continue
		}
		s.attempts[kept] = attempt
		s.capturedAt[kept] = s.capturedAt[i]
		kept++
	}
	clear(s.attempts[kept:])
	s.attempts = s.attempts[:kept]
	s.capturedAt = s.capturedAt[:kept]
	return cleared, nil
}

func capturedAttemptBytes(a Attempt) uint32 {
	return uint32(len(a.TenantID) + len(a.IntentID) + len(a.MessagePurpose) + len(a.Recipient) + len(a.Subject) + len(a.Body) + len(a.ContentType) + len(a.IdempotencyKey))
}
