package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestPrivacyArchiveHoldOriginalWindowKeepsEarliestDeadline(t *testing.T) {
	now := time.Now()
	for _, tt := range []struct {
		name        string
		observation time.Duration
		password    time.Duration
		totp        time.Duration
		parent      time.Duration
		want        time.Duration
	}{
		{"observation", 5 * time.Second, 15 * time.Second, 12 * time.Second, 20 * time.Second, 5 * time.Second},
		{"password", 10 * time.Second, 4 * time.Second, 12 * time.Second, 20 * time.Second, 4 * time.Second},
		{"totp", 10 * time.Second, 15 * time.Second, 3 * time.Second, 20 * time.Second, 3 * time.Second},
		{"parent", 10 * time.Second, 15 * time.Second, 12 * time.Second, 2 * time.Second, 2 * time.Second},
		{"exclusive expiration", 0, 15 * time.Second, 12 * time.Second, 20 * time.Second, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			parent, cancel := context.WithDeadline(t.Context(), now.Add(tt.parent))
			defer cancel()
			ctx, done, err := archiveHoldOriginalWindow(parent, now, now.Add(tt.observation), now.Add(tt.password), now.Add(tt.totp))
			if tt.want == 0 {
				var denied identity.ForbiddenError
				if ctx != nil || done != nil || !errors.As(err, &denied) {
					t.Fatal("an elapsed cutoff admitted archive I/O")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer done()
			deadline, ok := ctx.Deadline()
			if target := now.Add(tt.want); !ok || deadline.Before(target) || deadline.After(target.Add(time.Second)) {
				t.Fatal("archive deadline did not preserve the earliest original cutoff", deadline)
			}
		})
	}
}

func TestPrivacyArchiveHoldRejectsCanceledFenceAcknowledgement(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	called := false
	p := privacyArchiveHoldPhase{owner: &PrivacyArchiveHoldAdministrator{config: PrivacyArchiveHoldAdministratorConfig{
		Fence: func(context.Context, identity.TenantID, identity.UserID, uint64, bool) error {
			called = true
			cancel()
			return nil
		},
	}}}
	if err := p.transitionFence(ctx, false); !called || !errors.Is(err, context.Canceled) {
		t.Fatal("a callback returning after deadline cancellation acknowledged release", err)
	}
}
