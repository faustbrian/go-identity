//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// testActiveTOTPPrimaryCustody drives the active TOTP primary source over a
// real stored password/TOTP session: its cookie, synchronizer and subject are
// checked on preparation, its snapshot restores only the same owners, and a
// continuation reads the current record once.
func testActiveTOTPPrimaryCustody(t *testing.T, ctx context.Context, pool *database.Pool, config SessionServiceConfig, original session.Session, issuedToken session.Token) {
	t.Helper()
	// The source judges each read on the wall clock, so its reader takes the
	// wall clock too, a fixed second behind: every read it accepts is then
	// already current when the source checks it, with no waiting.
	config.Validation.Clock = sessionReadClock(func() time.Time { return time.Now().Add(-time.Second) })
	base, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	csrfKey, err := session.NewCSRFKey(43, bytes.Repeat([]byte{75}, 32))
	if err != nil {
		t.Fatal(err)
	}
	originalWire, _, err := encodeRecord(original)
	if err != nil {
		t.Fatal(err)
	}
	store := func(t *testing.T, wire []byte) {
		t.Helper()
		if _, err := pool.Raw().Exec(ctx, `UPDATE session_store.sessions SET record=$3 WHERE tenant_id=$1 AND session_id=$2`, string(base.TenantID), base.SessionID, wire); err != nil {
			t.Fatal(err)
		}
	}
	defer store(t, originalWire)
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	state, err := csrf.Digest(csrfKey, session.CSRFBinding{TenantID: base.TenantID, SessionID: base.SessionID, SessionVersion: base.Version})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithPasswordMFAAndCSRF(base, original.MFAAuthentication(), state)
	if err != nil {
		t.Fatal(err)
	}
	recordWire, _, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	store(t, recordWire)
	revealed, err := issuedToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	cookie := bearerauth.NewBearerCredential(revealed)
	source, err := NewPasswordActiveTOTPPrimarySource(pool, PasswordActiveTOTPPrimaryConfig{Session: config, CSRFKeys: []session.CSRFKey{csrfKey}})
	if err != nil {
		t.Fatal(err)
	}
	regeneration := func(t *testing.T) mfa.RecoveryRegenerateRequest {
		t.Helper()
		r := activeTOTPRegeneration(t)
		r.TenantID, r.Session, r.CSRFToken = base.TenantID, cookie, csrf
		r.FactorProof.Tenant, r.FactorProof.Subject = string(base.TenantID), string(base.UserID)
		r.Caller = authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Tenant: authorization.TenantID(base.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(base.UserID)}, Action: "identity.mfa.recovery-regenerate", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(base.UserID)}}}
		if err := r.Validate(); err != nil {
			t.Fatal("stored-session regeneration request is invalid", err)
		}
		return r
	}
	request := regeneration(t)

	primary, got, err := source.PrepareRegeneration(ctx, request)
	if err != nil || !got.Authenticated {
		t.Fatal("the stored session's own cookie and synchronizer were refused", err)
	}
	if held, err := primary.Original(); err != nil || !sameOAuthSelectionSession(held, got.Session) {
		t.Fatal("preparation did not keep the read session", err)
	}
	if deadline, err := primary.Deadline(); err != nil || !deadline.Equal(got.ValidUntil()) {
		t.Fatal("preparation renewed or lost the read deadline", deadline, got.ValidUntil(), err)
	}

	t.Run("preparation refuses another subject or synchronizer", func(t *testing.T) {
		other := request
		other.Caller = request.Caller.Clone()
		other.Caller.Request.Subject.ID, other.Caller.Request.Resource.ID, other.FactorProof.Subject = "other-user", "other-user", "other-user"
		if other.Validate() != nil {
			t.Fatal("another-subject request is invalid")
		}
		if p, g, err := source.PrepareRegeneration(ctx, other); err != (identity.ForbiddenError{}) || p != nil || g.Authenticated {
			t.Fatal("another subject prepared the stored session", err)
		}
		wrong, err := session.NewCSRFToken()
		if err != nil {
			t.Fatal(err)
		}
		forged := request
		forged.CSRFToken = wrong
		if p, g, err := source.PrepareRegeneration(ctx, forged); err != (identity.ForbiddenError{}) || p != nil || g.Authenticated {
			t.Fatal("a wrong synchronizer prepared regeneration", err)
		}
		update := activeTOTPFactorUpdate(t)
		update.TenantID, update.Session, update.CSRFToken, update.FactorProof.Tenant, update.FactorProof.Subject = base.TenantID, cookie, wrong, string(base.TenantID), string(base.UserID)
		update.Caller = request.Caller.Clone()
		update.Caller.Request.Action = "identity.mfa.factor-update"
		if err := update.Validate(); err != nil {
			t.Fatal("stored-session update request is invalid", err)
		}
		// Keyed preparation tells a wrong synchronizer apart as a denied proof.
		if p, g, err := source.PrepareFactorUpdate(ctx, update, update.CommandID); err != (identity.ProofDeniedError{}) || p != nil || g.Authenticated {
			t.Fatal("keyed preparation did not deny a wrong synchronizer", err)
		}
		update.CSRFToken = csrf
		if p, _, err := source.PrepareFactorUpdate(ctx, update, update.CommandID); err != nil || p == nil {
			t.Fatal("keyed preparation refused the stored synchronizer", err)
		}
	})

	t.Run("preparation refuses a source without the synchronizer key", func(t *testing.T) {
		other, err := session.NewCSRFKey(44, bytes.Repeat([]byte{76}, 32))
		if err != nil {
			t.Fatal(err)
		}
		keyless, err := NewPasswordActiveTOTPPrimarySource(pool, PasswordActiveTOTPPrimaryConfig{Session: config, CSRFKeys: []session.CSRFKey{other}})
		if err != nil {
			t.Fatal(err)
		}
		if p, g, err := keyless.PrepareRegeneration(ctx, request); err != (identity.ForbiddenError{}) || p != nil || g.Authenticated {
			t.Fatal("a source without the session's synchronizer key prepared it", err)
		}
	})

	wire, err := primary.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	t.Run("a snapshot restores only under the same owners", func(t *testing.T) {
		restored, err := source.RestoreRegeneration(ctx, request, wire)
		if err != nil {
			t.Fatal("the source's own snapshot did not restore", err)
		}
		if held, err := restored.Original(); err != nil || !sameOAuthSelectionSession(held, got.Session) {
			t.Fatal("restoration lost the original session", err)
		}
		if deadline, err := restored.Deadline(); err != nil || !deadline.Equal(got.ValidUntil()) {
			t.Fatal("restoration renewed the original deadline", deadline, err)
		}
		var v activePrimarySnapshot
		if err := json.Unmarshal(wire, &v); err != nil {
			t.Fatal(err)
		}
		// Control: the unchanged snapshot re-encoded the same way restores,
		// so each tampered row below is refused for its own field.
		unchanged, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if p, err := source.RestoreRegeneration(ctx, request, unchanged); err != nil || p == nil {
			t.Fatal("the unchanged re-encoded snapshot did not restore", err)
		}
		for name, change := range map[string]func(*activePrimarySnapshot){
			"another schema":  func(v *activePrimarySnapshot) { v.Schema = 2 },
			"another profile": func(v *activePrimarySnapshot) { v.Profile.Audience = "service-b" },
			"another store":   func(v *activePrimarySnapshot) { v.Store.Schema = "session_other" },
			"no deadline":     func(v *activePrimarySnapshot) { v.Until = time.Time{} },
		} {
			changed := v
			changed.Fields = append([]identity.FeatureField(nil), v.Fields...)
			change(&changed)
			altered, err := json.Marshal(changed)
			if err != nil {
				t.Fatal(err)
			}
			if p, err := source.RestoreRegeneration(ctx, request, altered); err == nil || p != nil {
				t.Fatal(name, "restored", err)
			}
		}
		if p, err := source.RestoreRegeneration(ctx, request, append(bytes.Clone(wire), []byte(" {}")...)); err != (identity.ForbiddenError{}) || p != nil {
			t.Fatal("a snapshot with trailing data restored", err)
		}
		other := request
		other.Caller = request.Caller.Clone()
		other.Caller.Request.Subject.ID, other.Caller.Request.Resource.ID, other.FactorProof.Subject = "other-user", "other-user", "other-user"
		if p, err := source.RestoreRegeneration(ctx, other, wire); err == nil || p != nil {
			t.Fatal("another subject restored the snapshot", err)
		}
	})

	t.Run("a continuation reads the current record once", func(t *testing.T) {
		uri := activeTOTPURI(t)
		uri.TenantID, uri.Session, uri.CSRFToken = base.TenantID, cookie, csrf
		uri.Caller = request.Caller.Clone()
		uri.Caller.Request.Action = "identity.mfa.totp-uri"
		if err := uri.Validate(); err != nil {
			t.Fatal("stored-session URI request is invalid", err)
		}
		far := got.ValidUntil().Add(time.Hour)
		replacement, err := source.RestoreReplacementForURI(ctx, uri, wire, far)
		if err != nil {
			t.Fatal("the source's own snapshot did not restore a replacement", err)
		}
		if _, err := replacement.Deadline(); err != (identity.ForbiddenError{}) {
			t.Fatal("an unread continuation returned a deadline", err)
		}
		if originalUntil, err := replacement.OriginalDeadline(); err != nil || !originalUntil.Equal(got.ValidUntil()) {
			t.Fatal("a continuation lost the original deadline", originalUntil, err)
		}
		if err := replacement.ReadCurrent(ctx); err != nil {
			t.Fatal("the unchanged record was not read", err)
		}
		deadline, err := replacement.Deadline()
		if err != nil || !deadline.After(time.Time{}) || deadline.After(far) {
			t.Fatal("a continuation's deadline exceeded its ceiling", deadline, err)
		}
		near := time.Now().Add(time.Minute)
		if near.After(deadline) {
			near = deadline.Add(-time.Millisecond)
		}
		ceilinged, err := source.RestoreReplacementForURI(ctx, uri, wire, near)
		if err != nil {
			t.Fatal(err)
		}
		if err := ceilinged.ReadCurrent(ctx); err != nil {
			t.Fatal(err)
		}
		if got, err := ceilinged.Deadline(); err != nil || !got.Equal(near) {
			t.Fatal("a continuation did not keep its earlier ceiling", got, near, err)
		}
		// A changed record is a different session, not the one restored.
		stale, err := source.RestoreReplacementForURI(ctx, uri, wire, far)
		if err != nil {
			t.Fatal(err)
		}
		other, err := session.NewCSRFToken()
		if err != nil {
			t.Fatal(err)
		}
		otherState, err := other.Digest(csrfKey, session.CSRFBinding{TenantID: base.TenantID, SessionID: base.SessionID, SessionVersion: base.Version})
		if err != nil {
			t.Fatal(err)
		}
		changed, err := session.NewSessionWithPasswordMFAAndCSRF(base, original.MFAAuthentication(), otherState)
		if err != nil {
			t.Fatal(err)
		}
		changedWire, _, err := encodeRecord(changed)
		if err != nil {
			t.Fatal(err)
		}
		store(t, changedWire)
		defer store(t, recordWire)
		if err := stale.ReadCurrent(ctx); err != (identity.ForbiddenError{}) {
			t.Fatal("a changed record was read as the restored session", err)
		}
	})

	t.Run("commands bind only the prepared request", func(t *testing.T) {
		binding := identity.CommandBinding{TenantID: base.TenantID, UserID: base.UserID, ActorID: identity.ActorID(base.UserID), ActorKind: authorization.SubjectUser, CommandID: request.CommandID, OperationID: "identity.mfa.recovery-regenerate", SchemaID: "mfa-recovery-regenerate", SchemaVersion: 1, RecordID: string(base.UserID), CorrelationID: "regenerate-a", PolicyID: "mfa", PolicyVersion: 1}
		for name, change := range map[string]func(*identity.CommandBinding){
			"another command":   func(b *identity.CommandBinding) { b.CommandID = "AAAAAAAAAAAAAAAAAAAACA" },
			"another tenant":    func(b *identity.CommandBinding) { b.TenantID = "tenant-other" },
			"another user":      func(b *identity.CommandBinding) { b.UserID = "other-user" },
			"another operation": func(b *identity.CommandBinding) { b.OperationID = "identity.mfa.disable" },
			"a foreign schema":  func(b *identity.CommandBinding) { b.SchemaID = "session-revoke" },
		} {
			b := binding
			change(&b)
			if c, err := primary.Command(b, nil); err != (identity.ForbiddenError{}) || c != (identity.Command{}) {
				t.Fatal(name, "built a command", err)
			}
		}
		c, err := primary.Command(binding, nil)
		if err != nil {
			t.Fatal("the prepared binding built no command", err)
		}
		if err := primary.Admit(ctx, kernel.Work{}, nil, c); err != (identity.ForbiddenError{}) {
			t.Fatal("an owner that cannot prepare was admitted", err)
		}
		if err := primary.Check(ctx, kernel.Work{}, nil, c); err != (identity.ForbiddenError{}) {
			t.Fatal("an owner that cannot commit was checked", err)
		}
		if err := primary.Admit(ctx, kernel.Work{}, nil, identity.Command{}); err != (identity.ForbiddenError{}) {
			t.Fatal("a command that was never built was admitted", err)
		}
	})
}
