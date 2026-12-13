package postgres

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func firstPasswordRecordFixture(t testing.TB, csrf bool) otp.Continuation {
	t.Helper()
	_, _, verified := sessionCustodyFixture(t)
	s, _ := verified.Bindings()
	a, _ := s.Authority.Bindings()
	a.ActiveOrganizationID = ""
	a.Organization, a.Factor, a.Passkey = session.OptionalAuthorityBinding{}, session.OptionalAuthorityBinding{}, session.OptionalAuthorityBinding{}
	var err error
	s.Authority, err = session.NewAuthoritySnapshot(a)
	if err != nil {
		t.Fatal(err)
	}
	s.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationOTP}
	p, err := session.NewOTPAuthentication(session.OTPAuthenticationSpec{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", SendCommandID: "AgICAgICAgICAgICAgICAg", ChallengeID: "source-challenge", AttemptID: "AwMDAwMDAwMDAwMDAwMDAw", IdentifierID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", IdentifierKind: identity.IdentifierEmail, IdentifierVersion: ^uint64(0), VerificationVersion: ^uint64(0), AuthenticatedAt: s.IssuedAt.Add(-time.Minute), ValidUntil: s.IssuedAt.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	original, err := session.NewSessionWithOTP(s, p)
	if csrf {
		state, e := session.NewCSRFState(session.CSRFStateSpec{Binding: session.CSRFBinding{TenantID: s.TenantID, SessionID: s.SessionID, SessionVersion: s.Version}, KeyVersion: 3, Digest: [32]byte{9}})
		if e != nil {
			t.Fatal(e)
		}
		original, err = session.NewSessionWithOTPAndCSRF(s, p, state)
	}
	if err != nil {
		t.Fatal(err)
	}
	at := s.IssuedAt.Add(2 * time.Minute).Truncate(time.Microsecond)
	binding := otp.OTPFirstPasswordBinding{ActorID: identity.ActorID(s.UserID), ActorKind: authorization.SubjectUser, TargetID: "first-password-target", PolicyID: "first-password-policy", PolicyVersion: ^uint64(0), IssuedAt: at, ExpiresAt: at.Add(time.Minute)}
	flow, err := otp.NewOTPFirstPasswordAuthorization(original, binding)
	if err != nil {
		t.Fatal(err)
	}
	destination, _ := otp.NewDestinationInput("verified@example.test")
	continuation, err := otp.NewContinuation(otp.DigestScopeSpec{TenantID: string(s.TenantID), SubjectID: string(s.UserID), Purpose: otp.PurposeStepUp, Channel: otp.ChannelEmail, Destination: destination, ChallengeID: "first-password-challenge", TargetID: binding.TargetID, PolicyVersion: binding.PolicyVersion, Generation: ^uint64(0)}, flow, session.RememberPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	return continuation
}

func TestFirstPasswordContinuationRecordPreservesExactOriginalCustody(t *testing.T) {
	for _, csrf := range []bool{false, true} {
		original := firstPasswordRecordFixture(t, csrf)
		wire, err := encodeFirstPasswordContinuation(original)
		if err != nil || len(wire) == 0 {
			t.Fatal(err)
		}
		restored, err := decodeFirstPasswordContinuation(wire, "tenant", "user")
		if err != nil {
			t.Fatal("original first-password custody could not reconstruct", err)
		}
		want, _ := original.Bindings()
		got, _ := restored.Bindings()
		before, binding, _ := want.Authorization.OTPFirstPasswordSession()
		after, afterBinding, ok := got.Authorization.OTPFirstPasswordSession()
		beforeFields, _ := sessionpg.OriginalSessionFields(before)
		afterFields, _ := sessionpg.OriginalSessionFields(after)
		if !ok || !reflect.DeepEqual(beforeFields, afterFields) || binding != afterBinding || want.Scope != got.Scope || got.RememberPolicy != (session.RememberPolicy{}) {
			t.Fatal("original source, action, deadline or full-width value changed")
		}
		if _, ordinary := got.Authorization.AuthenticatedSession(); ordinary {
			t.Fatal("new source custody entered the old authenticated-session arm")
		}
		again, err := encodeFirstPasswordContinuation(restored)
		if err != nil || !bytes.Equal(wire, again) {
			t.Fatal("noncanonical custody reconstruction", err)
		}
		// The core's real command MAC must accept only the same reconstructed
		// declaration. This is custody verification, not challenge admission.
		op := identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.set", SchemaID: "password-set-test-only", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
		b := identity.CommandBinding{CommandID: "BAQEBAQEBAQEBAQEBAQEBA", TenantID: "tenant", UserID: "user", ActorID: binding.ActorID, ActorKind: binding.ActorKind, OperationID: op.OperationID, PolicyID: binding.PolicyID, PolicyVersion: binding.PolicyVersion, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, CorrelationID: "test-first-password", RecordID: binding.TargetID}
		issuer, _ := otp.NewAttemptIssuer(7, [32]byte{9})
		code, _ := auth.NewOneTimeCode("123456")
		attempt, err := issuer.PrepareForCommand(t.Context(), b, op, original, otp.AttemptModeConsume, 1, code)
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := issuer.SealForCommand(attempt)
		if err != nil {
			t.Fatal(err)
		}
		sealed.Attempt.Continuation = restored
		if err := issuer.VerifyCommandRecord(sealed); err != nil {
			t.Fatal("native restoration changed the authenticated core record", err)
		}
		if _, err := issuer.RestoreForCommand(sealed, code); err != nil {
			t.Fatal("same-code original custody could not restore", err)
		}
		clear(wire)
		owned, err := encodeFirstPasswordContinuation(restored)
		if err != nil || !bytes.Equal(owned, again) {
			t.Fatal("caller buffer mutation changed restored original custody", err)
		}
	}
}

func TestFirstPasswordContinuationRecordRejectsForeignAndMalformedFrames(t *testing.T) {
	for _, csrf := range []bool{false, true} {
		wire, err := encodeFirstPasswordContinuation(firstPasswordRecordFixture(t, csrf))
		if err != nil {
			t.Fatal(err)
		}
		for n := range len(wire) {
			if _, err := decodeFirstPasswordContinuation(wire[:n], "tenant", "user"); !errors.Is(err, ErrInvalidCommand) {
				t.Fatal("truncated first-password record accepted", err)
			}
		}
		for _, malformed := range [][]byte{append(bytes.Clone(wire), 0), make([]byte, 8193), []byte(issuanceRecordPrefix), []byte(sessionRecordPrefix)} {
			if _, err := decodeFirstPasswordContinuation(malformed, "tenant", "user"); !errors.Is(err, ErrInvalidCommand) {
				t.Fatal("foreign or oversized record accepted", err)
			}
		}
		for _, scope := range [][2]string{{"foreign", "user"}, {"tenant", "foreign"}, {"", "user"}, {"tenant", ""}} {
			if _, err := decodeFirstPasswordContinuation(wire, identity.TenantID(scope[0]), identity.UserID(scope[1])); !errors.Is(err, ErrInvalidCommand) {
				t.Fatal("record retargeted to another outer owner scope", err)
			}
		}
		if _, err := decodeIssuanceRecord(wire); !errors.Is(err, ErrInvalidCommand) {
			t.Fatal("ordinary issuance decoder accepted unselected first-password custody")
		}
		if _, err := decodeAttemptRecord(wire, identity.CommandBinding{}, identity.FeatureOperation{}); !errors.Is(err, ErrInvalidCommand) {
			t.Fatal("ordinary attempt decoder accepted unselected first-password custody")
		}
		other := bytes.Clone(wire)
		other[len(firstPasswordContinuationPrefix)] = byte(otp.FlowAuthorizationAuthenticatedSession)
		if _, err := decodeFirstPasswordContinuation(other, "tenant", "user"); !errors.Is(err, ErrInvalidCommand) {
			t.Fatal("first-password profile accepted a changed discriminant")
		}
	}
	if _, err := encodeFirstPasswordContinuation(otp.Continuation{}); !errors.Is(err, ErrInvalidCommand) {
		t.Fatal("zero continuation encoded")
	}
	_, _, ordinary := sessionCustodyFixture(t)
	flow, _ := otp.NewBoundSessionAuthorization(ordinary)
	destination, _ := otp.NewDestinationInput("verified@example.test")
	legacy, err := otp.NewContinuation(otp.DigestScopeSpec{TenantID: "tenant", SubjectID: "user", Purpose: otp.PurposeStepUp, Channel: otp.ChannelEmail, Destination: destination, ChallengeID: "challenge", TargetID: "target", PolicyVersion: 1, Generation: 1}, flow, session.RememberPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := encodeFirstPasswordContinuation(legacy); !errors.Is(err, ErrInvalidCommand) {
		t.Fatal("ordinary source implicitly upgraded to first-password custody")
	}
}

func FuzzFirstPasswordContinuationRecord(f *testing.F) {
	for _, csrf := range []bool{false, true} {
		wire, err := encodeFirstPasswordContinuation(firstPasswordRecordFixture(f, csrf))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(wire)
	}
	f.Add([]byte{})
	f.Add([]byte(firstPasswordContinuationPrefix))
	f.Fuzz(func(t *testing.T, data []byte) {
		restored, err := decodeFirstPasswordContinuation(data, "tenant", "user")
		if err != nil {
			return
		}
		encoded, err := encodeFirstPasswordContinuation(restored)
		if err != nil || !bytes.Equal(data, encoded) {
			t.Fatal("accepted first-password record did not conserve its exact canonical declaration", err)
		}
	})
}
