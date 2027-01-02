package otphttp

import (
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

func TestIssuedSessionCurrentRefusesAZeroSession(t *testing.T) {
	now := time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC)
	if at, ok := issuedSessionCurrent(session.Session{}, now.Add(time.Hour), now); ok || !at.IsZero() {
		t.Fatal("a zero session was judged current", at, ok)
	}
}
