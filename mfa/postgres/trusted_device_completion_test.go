package mfapostgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func deviceCompletionFixture(t testing.TB) (*lockedTrustedDeviceCompletion, time.Time) {
	t.Helper()
	continuation := continuationFixture(t)
	c, _ := continuation.Bindings()
	c.PrimaryProofID = "AwMDAwMDAwMDAwMDAwMDAw"
	var err error
	continuation, err = mfa.NewPartialAuthContinuation(c)
	if err != nil {
		t.Fatal(err)
	}
	scope, _ := continuation.ScopeDigest()
	key, _ := session.NewTrustedDeviceLookupKey(1, []byte("fixture-device-lookup-independent-key"))
	policy, _ := mfa.NewTrustedDevicePolicy(30*24*time.Hour, 24*time.Hour)
	engine, err := NewTrustedDeviceCompletion(TrustedDeviceCompletionConfig{Deployment: "fixture", SessionSchema: "session_store", Policy: policy, LookupKeys: map[uint32]session.TrustedDeviceLookupKey{1: key}, CurrentKeyVersion: 1, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	device, err := mfa.NewTrustedDevice("BwcHBwcHBwcHBwcHBwcHBw", c.SubjectID, c.IssuedAt.Add(28*24*time.Hour), 1)
	if err != nil {
		t.Fatal(err)
	}
	binding := identity.CommandBinding{TenantID: c.TenantID, CommandID: "BAQEBAQEBAQEBAQEBAQEBA", OperationID: "identity.mfa.trusted-device-use"}
	origin, _ := base64.RawURLEncoding.DecodeString("CAgICAgICAgICAgICAgICA")
	b := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	factor, _ := FactorAuthorityKey(c.TenantID, identity.UserID(c.SubjectID))
	a := session.AuthoritySnapshotSpec{Global: b("global"), Tenant: b("tenant"), User: b("user"), Identifier: b("identifier"), Credential: b("credential"), Authorization: b("authorization"), Session: b("session/new"), SessionFamily: b("family/new"), Factor: session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: factor, Version: c.FactorVersion}}}
	vector, err := session.NewAuthoritySnapshot(a)
	if err != nil {
		t.Fatal(err)
	}
	remember, _ := c.RememberPolicy.Bindings()
	d, err := session.NewTrustedDeviceAuthentication(session.TrustedDeviceAuthenticationSpec{TenantID: c.TenantID, UserID: identity.UserID(c.SubjectID), CommandID: binding.CommandID, PrimaryCommandID: identity.CommandID(c.PrimaryProofID), ContinuationID: identity.CommandID(c.ID), ContinuationScopeDigest: scope, ContinuationVersion: c.Version, DeviceID: identity.CommandID(device.ID), DeviceOriginCommandID: "CAgICAgICAgICAgICAgICA", DeviceVersion: 1, FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 3, FactorAuthorityVersion: c.FactorVersion, Remember: remember, CheckedAt: c.IssuedAt, ValidUntil: c.ExpiresAt})
	if err != nil {
		t.Fatal(err)
	}
	spec := session.SessionSpec{TenantID: c.TenantID, UserID: identity.UserID(c.SubjectID), SessionID: "new-session", FamilyID: "new-family", Audience: c.Audience, Version: 1, FamilyVersion: 1, Remember: c.RememberPolicy, Authority: vector, Lookup: session.TokenDigest{KeyVersion: 1, Sum: [32]byte{1}}, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationTrustedDevice, Proof: auth.Proof{ID: c.PrimaryProofID, Tenant: string(c.TenantID), Subject: string(c.SubjectID), Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: session.PasswordMFAPrimaryPurpose, Audience: c.Audience, IssuedAt: c.IssuedAt, ExpiresAt: c.PrimaryProofExpiresAt}, ProofVersion: 1, CredentialID: "password", CredentialVersion: 1}, IssuedAt: c.IssuedAt, LastActivityAt: c.IssuedAt}
	record, err := session.NewSessionWithTrustedDevice(spec, d)
	if err != nil {
		t.Fatal(err)
	}
	a.SessionFamily = b("family/original")
	wire, _ := json.Marshal(a)
	oldToken, _ := session.ParseToken(strings.Repeat("A", 42) + "E")
	newToken, _ := session.ParseToken(strings.Repeat("B", 42) + "A")
	state := &lockedTrustedDeviceCompletion{engine: engine, binding: kernel.CapabilityReservationBinding{Command: binding}, plan: kernel.MFACompletionPlan{ScopeDigest: scope}, input: TrustedDeviceCompletionInput{Device: device, Token: oldToken, LookupKeyVersion: 1, SuccessorID: "CQkJCQkJCQkJCQkJCQkJCQ", SuccessorToken: newToken}, continuation: continuation, record: record, row: trustedDeviceCompletionRow{version: "1", factor: "BgYGBgYGBgYGBgYGBgYGBg", enrollment: "3", factorVersion: fmt.Sprint(c.FactorVersion), origin: origin, originPurpose: "identity.mfa.totp-verify", family: "original-family", familyVersion: "1", authority: wire, issued: c.IssuedAt.Add(-24 * time.Hour), expires: device.ExpiresAt}}
	return state, c.IssuedAt
}

func TestTrustedDeviceCompletionBindsActualDevicePrimaryAndAuthority(t *testing.T) {
	state, now := deviceCompletionFixture(t)
	if err := state.validateRecord(now); err != nil {
		t.Fatal("original device/password scope denied", err)
	}
	for name, mutate := range map[string]func(*lockedTrustedDeviceCompletion){
		"device version": func(s *lockedTrustedDeviceCompletion) { s.row.version = "2" },
		"factor":         func(s *lockedTrustedDeviceCompletion) { s.row.factor = "CQkJCQkJCQkJCQkJCQkJCQ" },
		"enrollment":     func(s *lockedTrustedDeviceCompletion) { s.row.enrollment = "4" },
		"factor reset":   func(s *lockedTrustedDeviceCompletion) { s.row.factorVersion = "999" },
		"origin":         func(s *lockedTrustedDeviceCompletion) { s.row.origin = make([]byte, 16) },
		"credential authority": func(s *lockedTrustedDeviceCompletion) {
			var a session.AuthoritySnapshotSpec
			_ = json.Unmarshal(s.row.authority, &a)
			a.Credential.Version++
			s.row.authority, _ = json.Marshal(a)
		},
		"original family reused": func(s *lockedTrustedDeviceCompletion) { s.row.family = "new-family" },
		"expiry changed":         func(s *lockedTrustedDeviceCompletion) { s.row.expires = s.row.expires.Add(time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			changed, _ := deviceCompletionFixture(t)
			mutate(changed)
			if err := changed.validateRecord(now); err == nil {
				t.Fatal("changed device/primary authority admitted")
			}
		})
	}
	// The successor session's IssuedAt is application time: database time may
	// trail it by identity.MaximumStampLead (mfa/postgres/clock_deadline.go).
	if err := state.validateRecord(now.Add(-100 * time.Millisecond)); err != nil {
		t.Fatal("database time 100ms behind the application-stamped check denied", err)
	}
	if state.validateRecord(now.Add(-identity.MaximumStampLead-time.Nanosecond)) == nil || state.validateRecord(now.Add(2*time.Minute)) == nil {
		t.Fatal("check beyond the stamp lead or exclusively expired admitted")
	}
}

func TestTrustedDeviceCompletionRequiresActualWorkAndRisk(t *testing.T) {
	state, _ := deviceCompletionFixture(t)
	b := state.binding.Command
	b.AnonymousFlowID = "bbbbbbbbbbbbbbbbbbbbbg"
	if fields, err := state.engine.Fields(b, state.input); err == nil || fields != nil {
		t.Fatal("device metadata substituted real risk evaluation")
	}
	if _, err := state.engine.Lock(t.Context(), kernel.Work{}, nil, identity.Command{}, state.input, state.record); err == nil {
		t.Fatal("unprotected Work acquired device custody")
	}
	if _, err := RecordTrustedDeviceCompletion(t.Context(), kernel.Work{}, nil, identity.Command{}, LockedTrustedDeviceCompletion{}); err == nil {
		t.Fatal("zero custody completed a continuation")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := RecordTrustedDeviceCompletion(ctx, kernel.Work{}, nil, identity.Command{}, LockedTrustedDeviceCompletion{}); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
	if err := RequireRecordedTrustedDeviceCompletion(t.Context(), kernel.Work{}, nil, identity.Command{}, LockedTrustedDeviceCompletion{}); err == nil {
		t.Fatal("zero custody replaced recorded device use")
	}
	if _, _, err := (TrustedDeviceIssueReceipt{}).Release(identity.CommandResult{Outcome: identity.CommitOutcomeUnknown}); err == nil {
		t.Fatal("unknown outcome released a replacement credential")
	}
}

func TestTrustedDeviceCompletionAgeIsExactAndDoesNotRenew(t *testing.T) {
	state, now := deviceCompletionFixture(t)
	for _, age := range []struct {
		delta time.Duration
		due   bool
	}{{-time.Nanosecond, false}, {0, true}, {time.Nanosecond, true}} {
		at := now.Add(age.delta)
		timing, err := state.engine.config.Policy.Evaluate(at, state.row.issued, state.input.Device)
		if err != nil || timing.RotationDue != age.due || !timing.ExpiresAt.Equal(state.row.expires) {
			t.Fatal("24-hour threshold or absolute expiry changed", err)
		}
	}
}

func TestTrustedDeviceCompletionKeyRotationCannotReuseTheSameBearer(t *testing.T) {
	state, _ := deviceCompletionFixture(t)
	key, err := session.NewTrustedDeviceLookupKey(2, []byte("fixture-new-independent-device-key-v2"))
	if err != nil {
		t.Fatal(err)
	}
	state.engine.config.LookupKeys[2] = key
	state.engine.config.CurrentKeyVersion = 2
	scope := session.TrustedDeviceLookupScope{Deployment: "fixture", TenantID: state.binding.Command.TenantID, UserID: identity.UserID(state.input.Device.SubjectID)}
	old, next, err := state.engine.lookups(state.input, scope)
	oldVersion, oldSum := old.Bindings()
	nextVersion, nextSum := next.Bindings()
	if err != nil || oldVersion != 1 || nextVersion != 2 || oldSum == nextSum {
		t.Fatal("retained lookup/current successor keys not preserved", err)
	}
	state.input.SuccessorToken = state.input.Token
	if _, _, err := state.engine.lookups(state.input, scope); err == nil {
		t.Fatal("new HMAC key disguised reuse of the old bearer")
	}
}

// A deliberately small stateful storage boundary observes the native storage
// transition, not PostgreSQL transaction isolation or rollback. The parent
// witness must prove those properties against real PostgreSQL.
type deviceUseMemoryStore struct {
	completed, oldRevoked bool
	successors            int
	remaining             int32
	conflict              bool
	successorKey          int64
	successorDigest       []byte
}

func (m *deviceUseMemoryStore) exec(_ context.Context, statement string, args ...any) (int64, error) {
	switch {
	case statement == trustedDeviceCompletionUpdateSQL:
		if m.completed {
			return 0, nil
		}
		m.completed, m.remaining = true, args[4].(int32)
		return 1, nil
	case strings.HasPrefix(statement, "UPDATE identity_mfa.trusted_devices"):
		if m.oldRevoked {
			return 0, nil
		}
		m.oldRevoked = true
		return 1, nil
	case strings.HasPrefix(statement, "INSERT INTO identity_mfa.trusted_devices"):
		if !m.oldRevoked || m.conflict || m.successors != 0 {
			return 0, nil
		}
		m.successors++
		m.successorKey = args[4].(int64)
		m.successorDigest = append([]byte(nil), args[5].([]byte)...)
		return 1, nil
	default:
		return 0, errors.New("unexpected storage operation")
	}
}

func TestTrustedDeviceUseCompletesOnceAndRotatesOnlyWhenDue(t *testing.T) {
	for _, age := range []struct {
		name     string
		duration time.Duration
		rotate   bool
	}{
		{"before boundary", 24*time.Hour - time.Nanosecond, false},
		{"at boundary", 24 * time.Hour, true},
		{"after boundary", 24*time.Hour + time.Nanosecond, true},
	} {
		t.Run(age.name, func(t *testing.T) {
			state, now := deviceCompletionFixture(t)
			state.row.issued = now.Add(-age.duration)
			memory := &deviceUseMemoryStore{}
			store := totpAttemptSQL{exec: memory.exec}
			receipt, err := completeTrustedDeviceUse(t.Context(), store, state, now)
			original, _ := state.continuation.Bindings()
			if err != nil || !memory.completed || memory.remaining != int32(original.AttemptsRemaining-1) || memory.oldRevoked != age.rotate {
				t.Fatal("original completion or exact rotation boundary changed", err)
			}
			if age.rotate {
				if memory.successors != 1 || receipt.state == nil || !receipt.state.device.ExpiresAt.Equal(state.row.expires) {
					t.Fatal("due use did not issue exactly one unchanged-expiry successor")
				}
			} else if memory.successors != 0 || receipt.state != nil {
				t.Fatal("young device use minted a successor")
			}
			if _, err := completeTrustedDeviceUse(t.Context(), store, state, now); err == nil || memory.successors > 1 {
				t.Fatal("replay completed or minted another successor")
			}
		})
	}
	state, now := deviceCompletionFixture(t)
	memory := &deviceUseMemoryStore{conflict: true}
	if receipt, err := completeTrustedDeviceUse(t.Context(), totpAttemptSQL{exec: memory.exec}, state, now); err == nil || receipt.state != nil {
		t.Fatal("conflicting successor disclosed credential")
	}
}
