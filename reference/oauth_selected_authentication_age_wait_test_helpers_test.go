//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"
	"time"
)

func (p *referenceOIDCSelectedAgeWaitFixture) expireInWork(t *testing.T, ctx context.Context, schema, originalUser string, deadline time.Time, run func()) {
	t.Helper()
	var err error
	var originalAttempt string
	if err := p.pool.Raw().QueryRow(ctx, `SELECT g.grant_id,a.expires_at,a.transition_command FROM `+schema+`.grants g JOIN `+schema+`.artifacts a ON a.grant_id=g.grant_id WHERE g.user_id=$1 AND g.version=1 AND a.kind=1 AND a.state='active'`, originalUser).Scan(&p.grant, &p.continuationExpiry, &originalAttempt); err != nil {
		t.Fatal(err)
	}
	p.oldAttempt, err = base64.RawURLEncoding.DecodeString(originalAttempt)
	if err != nil || len(p.oldAttempt) != 16 {
		t.Fatal("original continuation did not retain an exact native attempt")
	}
	blocker, err := p.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback(ctx)
	var blockerID uint32
	if err := blocker.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&blockerID); err != nil {
		t.Fatal(err)
	}
	p.armed.Store(true)
	finished := make(chan struct{})
	go func() { defer close(finished); run() }()
	joined, released := false, false
	defer func() {
		if !released {
			close(p.proceed)
		}
		_ = blocker.Rollback(ctx)
		if !joined {
			<-finished
		}
	}()
	select {
	case <-p.reached:
	case <-ctx.Done():
		t.Fatal("Reference did not reach actual post-start Work")
	case <-finished:
		joined = true
		t.Fatal("Reference returned before actual post-start Work")
	}
	if _, err := blocker.Exec(ctx, `SELECT grant_id FROM `+schema+`.grants WHERE grant_id=$1 FOR UPDATE`, p.grant); err != nil {
		t.Fatal(err)
	}
	close(p.proceed)
	released = true
	for {
		var waiting int
		if err := p.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid))`, blockerID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if !time.Now().Before(deadline) {
			t.Fatal("Reference did not reach real grant-row wait before original B age expired")
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			t.Fatal(ctx.Err())
		}
	}
	timer := time.NewTimer(time.Until(deadline.Add(time.Millisecond)))
	select {
	case <-timer.C:
	case <-ctx.Done():
		timer.Stop()
		t.Fatal(ctx.Err())
	}
	if err := blocker.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	<-finished
	joined = true
	if t.Failed() {
		return
	}
	var actualAttempt []byte
	if err := p.pool.Raw().QueryRow(ctx, `SELECT command_id FROM identity.commands WHERE purpose='identity.oauth-server.continue' AND command_id=$1 AND tenant_id=$2 AND state='aborted' AND terminal_class='reauthentication-required'`, p.oldAttempt, string(otpTenant)).Scan(&actualAttempt); err != nil || !bytes.Equal(actualAttempt, p.oldAttempt) {
		t.Fatal("Reference did not retain definitive NotCommitted/login_required for original A/B attempt", err)
	}
	var user string
	var version, codes int
	var expiry time.Time
	if err := p.pool.Raw().QueryRow(ctx, `SELECT g.user_id,g.version::integer,a.expires_at,(SELECT count(*) FROM `+schema+`.artifacts WHERE grant_id=$1 AND kind=2) FROM `+schema+`.grants g JOIN `+schema+`.artifacts a ON a.grant_id=g.grant_id WHERE g.grant_id=$1 AND a.kind=1`, p.grant).Scan(&user, &version, &expiry, &codes); err != nil || user != originalUser || version != 1 || codes != 0 || !expiry.Equal(p.continuationExpiry) {
		t.Fatal("post-wait denial changed original grant, code custody or deadline", err)
	}
}

func (p *referenceOIDCSelectedAgeWaitFixture) requireRetryCustody(t *testing.T, ctx context.Context, schema, selectedUser string) {
	t.Helper()
	var user string
	var version, grants, codes int
	var expiry, codeExpiry time.Time
	var currentAttempt string
	if err := p.pool.Raw().QueryRow(ctx, `SELECT g.user_id,g.version::integer,a.expires_at,a.transition_command,(SELECT count(*) FROM `+schema+`.grants WHERE grant_id=$1),(SELECT count(*) FROM `+schema+`.artifacts WHERE grant_id=$1 AND kind=2),(SELECT expires_at FROM `+schema+`.artifacts WHERE grant_id=$1 AND kind=2) FROM `+schema+`.grants g JOIN `+schema+`.artifacts a ON a.grant_id=g.grant_id WHERE g.grant_id=$1 AND a.kind=1`, p.grant).Scan(&user, &version, &expiry, &currentAttempt, &grants, &codes, &codeExpiry); err != nil || user != selectedUser || version < 2 || grants != 1 || codes != 1 || !expiry.Equal(p.continuationExpiry) || codeExpiry.After(p.continuationExpiry) || currentAttempt == base64.RawURLEncoding.EncodeToString(p.oldAttempt) {
		t.Fatalf("genuine Reference B2 retry custody: selected=%t version=%d grants=%d codes=%d deadline_retained=%t code_bounded=%t old_attempt_reused=%t error=%v", user == selectedUser, version, grants, codes, expiry.Equal(p.continuationExpiry), !codeExpiry.After(p.continuationExpiry), currentAttempt == base64.RawURLEncoding.EncodeToString(p.oldAttempt), err)
	}
}
