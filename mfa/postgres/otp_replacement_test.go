package mfapostgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestOTPReplacementRejectsTOTPOnlySuccessor(t *testing.T) {
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	p := &factorUpdatePhase{state: &factorUpdateState{otp: &otpActiveState{}, shared: &totpEnrollmentState{method: "otp", config: TOTPEnrollmentConfig{TTL: time.Minute}}, config: FactorUpdateConfig{Replacement: &TOTPReplacementConfig{RecoveryCodes: 2}}}, request: mfa.FactorUpdateRequest{Action: mfa.Replace, Origin: "https://identity.example", Network: "192.0.2.1"}}
	until := now.Add(time.Minute)
	in := factorUpdateInput{CreatedAt: now, ReplacementUntil: &until, ReplacementOrigin: p.request.Origin, ReplacementNetwork: p.request.Network, Binding: identity.CommandBinding{TenantID: "tenant", UserID: "user", CommandID: "AAAAAAAAAAAAAAAAAAAAAQ"}, Replacement: &PendingTOTPMetadata{TenantID: "tenant", UserID: "user", FactorID: "AAAAAAAAAAAAAAAAAAAAAg", AuthorityVersion: 1, CreatedAt: now, ExpiresAt: until}}
	in.Before.ID = "AAAAAAAAAAAAAAAAAAAAAw"
	in.Record.Original.CredentialID = string(in.Before.ID)
	in.Record.FactorAuthorityVersion = 1
	if p.validReplacementInput(&in) {
		t.Fatal("OTP replacement accepted a TOTP-only successor without original verified-recipient custody")
	}
}

func otpReplacementFixture() (*factorUpdatePhase, factorUpdateInput) {
	m := pendingOTPFixture()
	common := PendingTOTPMetadata{TenantID: m.TenantID, UserID: m.UserID, FactorID: m.FactorID, AuthorityVersion: m.AuthorityVersion, CreatedAt: m.CreatedAt, ExpiresAt: m.ExpiresAt}
	until := m.ExpiresAt
	p := &factorUpdatePhase{state: &factorUpdateState{otp: &otpActiveState{}, shared: &totpEnrollmentState{method: "otp", config: TOTPEnrollmentConfig{TTL: m.ExpiresAt.Sub(m.CreatedAt), RecoveryKeyVersion: 1, recoveryKey: func() [32]byte { return [32]byte{42} }}}, config: FactorUpdateConfig{Replacement: &TOTPReplacementConfig{RecoveryCodes: 2}}}, request: mfa.FactorUpdateRequest{Action: mfa.Replace, Origin: "https://identity.example", Network: "192.0.2.1"}}
	in := factorUpdateInput{CreatedAt: m.CreatedAt, ReplacementUntil: &until, ReplacementOrigin: p.request.Origin, ReplacementNetwork: p.request.Network, Binding: identity.CommandBinding{TenantID: m.TenantID, UserID: m.UserID, CommandID: "AAAAAAAAAAAAAAAAAAAAAg"}, Replacement: &common, OTPReplacement: &m}
	in.Before.ID = "AAAAAAAAAAAAAAAAAAAAAw"
	in.Record.Original.CredentialID = string(in.Before.ID)
	in.Record.FactorAuthorityVersion = m.AuthorityVersion
	return p, in
}

func TestOTPReplacementPreservesExactOriginalRecipientAndScope(t *testing.T) {
	p, in := otpReplacementFixture()
	if !p.validReplacementInput(&in) {
		t.Fatal("complete original email OTP successor rejected")
	}
	for name, change := range map[string]func(*factorUpdateInput){
		"tenant":               func(i *factorUpdateInput) { i.OTPReplacement.TenantID = "other-tenant" },
		"user":                 func(i *factorUpdateInput) { i.OTPReplacement.UserID = "other-user" },
		"factor":               func(i *factorUpdateInput) { i.OTPReplacement.FactorID = "AAAAAAAAAAAAAAAAAAAABA" },
		"authority":            func(i *factorUpdateInput) { i.OTPReplacement.AuthorityVersion++ },
		"missing-identifier":   func(i *factorUpdateInput) { i.OTPReplacement.IdentifierID = "" },
		"identifier-version":   func(i *factorUpdateInput) { i.OTPReplacement.IdentifierVersion = 0 },
		"verification-version": func(i *factorUpdateInput) { i.OTPReplacement.VerificationVersion = 0 },
		"sms":                  func(i *factorUpdateInput) { i.OTPReplacement.Channel = delivery.ChannelSMS },
		"expiry":               func(i *factorUpdateInput) { i.OTPReplacement.ExpiresAt = i.OTPReplacement.ExpiresAt.Add(time.Second) },
		"created":              func(i *factorUpdateInput) { i.OTPReplacement.CreatedAt = i.OTPReplacement.CreatedAt.Add(time.Second) },
		"origin":               func(i *factorUpdateInput) { i.ReplacementOrigin = "https://other.example" },
		"predecessor":          func(i *factorUpdateInput) { i.Before.ID = mfa.FactorID(i.Replacement.FactorID) },
	} {
		t.Run(name, func(t *testing.T) {
			p, in := otpReplacementFixture()
			change(&in)
			if p.validReplacementInput(&in) {
				t.Fatal("substituted OTP successor custody accepted")
			}
		})
	}
	p.request.Action = mfa.Rename
	if p.validReplacementInput(&in) {
		t.Fatal("rename retained a replacement ceremony")
	}
}

func TestOTPReplacementUsesRecoveryMaterialWithoutTOTPSecret(t *testing.T) {
	p, in := otpReplacementFixture()
	p.input = &in
	out, err := generateOTPEnrollmentMaterial(t.Context(), p.state.shared, *in.Replacement, in.OTPReplacement, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer clearEnrollmentOutput(&out)
	if len(out.Envelope) != 0 || out.OTP == nil || out.Schema != 2 || len(out.Codes) != 2 {
		t.Fatal("OTP successor generated authenticator custody or omitted recovery")
	}
	if err = p.restoreReplacementMaterial(t.Context(), 1, &out); err != nil {
		t.Fatal("genuine retained recovery custody rejected", err)
	}
	out.Envelope = []byte("not-an-otp-secret")
	if err = p.restoreReplacementMaterial(t.Context(), 1, &out); err == nil {
		t.Fatal("OTP replacement accepted foreign TOTP envelope")
	}
	out.Envelope = nil
	out.Digests[0] = [32]byte{}
	if err = p.restoreReplacementMaterial(t.Context(), 1, &out); err == nil {
		t.Fatal("OTP replacement accepted substituted recovery digest")
	}
}

func TestOTPReplacementHistoryIsAdditive(t *testing.T) {
	removal := OTPFactorRemovalMigrationSource{Base: OTPFactorManagementMigrationSource{Base: OTPFactorVerificationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	for _, base := range []migrations.Source{removal, OTPDisableMigrationSource{Base: removal, Version: 5}} {
		before, err := base.Load(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		source := otpReplacementMigrationFixtureSource(base, 21)
		after, err := source.Load(t.Context())
		if err != nil || len(after) != len(before)+5 {
			t.Fatal("separate expansion, validation and three concurrent indexes not appended", err)
		}
		for i := range before {
			if before[i] != after[i] {
				t.Fatal("replacement rewrote installed history")
			}
		}
		for i, step := range after[len(before):] {
			mode := migrations.TransactionModeDefault
			if i >= 2 {
				mode = migrations.TransactionModeNone
			}
			if step.Version() != migrations.Version(21+i) || step.TransactionMode() != mode || step.DownSQL() != "" {
				t.Fatal("replacement stage lost its permanent version, transaction mode or forward-only contract")
			}
		}
	}
}

func otpReplacementMigrationFixtureSource(base migrations.Source, version migrations.Version) OTPReplacementMigrationSource {
	return OTPReplacementMigrationSource{
		Base: base, Version: version, ValidationVersion: version + 1,
		PendingReplacementIndexVersion: version + 2, OTPPendingExpiryIndexVersion: version + 3,
		TOTPPendingExpiryIndexVersion: version + 4,
	}
}

type otpReplacementRetainedHistory []migrations.Migration

func (s otpReplacementRetainedHistory) Load(context.Context) ([]migrations.Migration, error) {
	return append([]migrations.Migration(nil), s...), nil
}

func TestOTPReplacementHistoryRejectsInvalidInputs(t *testing.T) {
	base := OTPDisableMigrationSource{Base: OTPFactorRemovalMigrationSource{Base: OTPFactorManagementMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	valid := otpReplacementMigrationFixtureSource(base, 21)
	for name, change := range map[string]func(*OTPReplacementMigrationSource){
		"missing base":       func(s *OTPReplacementMigrationSource) { s.Base = nil },
		"typed nil base":     func(s *OTPReplacementMigrationSource) { s.Base = (*MigrationSource)(nil) },
		"empty base":         func(s *OTPReplacementMigrationSource) { s.Base = otpReplacementRetainedHistory{} },
		"missing expansion":  func(s *OTPReplacementMigrationSource) { s.Version = 0 },
		"expansion conflict": func(s *OTPReplacementMigrationSource) { s.Version = 4 },
		"validation conflict": func(s *OTPReplacementMigrationSource) {
			s.ValidationVersion = s.Version
		},
		"unique conflict": func(s *OTPReplacementMigrationSource) {
			s.PendingReplacementIndexVersion = s.ValidationVersion
		},
		"otp expiry conflict": func(s *OTPReplacementMigrationSource) {
			s.OTPPendingExpiryIndexVersion = s.PendingReplacementIndexVersion
		},
		"totp expiry conflict": func(s *OTPReplacementMigrationSource) {
			s.TOTPPendingExpiryIndexVersion = s.OTPPendingExpiryIndexVersion
		},
		"overflow": func(s *OTPReplacementMigrationSource) {
			s.TOTPPendingExpiryIndexVersion = migrations.Version(math.MaxUint64)
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := valid
			change(&bad)
			if history, err := bad.Load(t.Context()); err == nil || history != nil {
				t.Fatal("invalid replacement history returned a partial or successful result")
			}
		})
	}
	if history, err := valid.Load(nil); err == nil || history != nil {
		t.Fatal("nil migration context accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := valid.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("migration cancellation lost", err)
	}
	before, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, changed := range []otpReplacementRetainedHistory{
		{before[1], before[0], before[2], before[3]},
		{before[0], before[1], before[1], before[2]},
		{before[0], before[2], before[3]},
		{before[0], before[1]},
	} {
		bad := valid
		bad.Base = changed
		if history, err := bad.Load(t.Context()); err == nil || history != nil {
			t.Fatal("unordered, duplicate or incomplete retained history accepted")
		}
	}
	for _, index := range []int{1, 2, 3} {
		changed := append(otpReplacementRetainedHistory(nil), before...)
		old := changed[index]
		changed[index], err = migrations.NewMigration(old.Version(), old.Name(), old.TransactionMode(), "SELECT 1;", "")
		if err != nil {
			t.Fatal(err)
		}
		bad := valid
		bad.Base = changed
		if history, err := bad.Load(t.Context()); err == nil || history != nil {
			t.Fatal("substituted management, removal or disable predecessor accepted")
		}
	}
}

func TestOTPReplacementContinuationRetainsManagementParent(t *testing.T) {
	_, in := otpReplacementFixture()
	input := otpEnrollmentSendInput{Schema: 2, Replacement: &in, RowVersion: 3, NativeInput: []byte("native-code-free-input")}
	plain, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	var restored otpEnrollmentSendInput
	if decodeEnrollmentJSON(plain, &restored) != nil {
		t.Fatal("original management parent failed roundtrip")
	}
	pending := restored.pending(4)
	if pending.binding() != in.Binding || pending.metadata() != *in.Replacement || pending.otpMetadata() == nil || *pending.otpMetadata() != *in.OTPReplacement || pending.AuthorityVersion != in.OTPReplacement.AuthorityVersion || pending.Input.Schema != 0 {
		t.Fatal("continuation fabricated enable parent or advanced factor authority")
	}
}

func TestOTPReplacementSessionDispositionRequiresActualActivatedCallback(t *testing.T) {
	for _, owner := range []kernel.FeatureExecutionContributor{nil, &factorUpdatePhase{}, &totpURIPhase{}} {
		if err := RequireOTPReplacementSessionDisposition(t.Context(), kernel.Work{}, owner, identity.Command{}); err == nil {
			t.Fatal("non-activated or consumer-shaped owner granted session disposition")
		}
		if err := RequireOTPReplacementEnrollment(t.Context(), kernel.Work{}, owner, identity.Command{}); err == nil {
			t.Fatal("non-native participant obtained replacement enrollment admission")
		}
	}
}

func TestOTPReplacementConfigurationRedactsBorrowedOwners(t *testing.T) {
	c := OTPReplacementContinuationConfig{Management: &FactorUpdateService{}}
	if got := fmt.Sprintf("%#v", c); got != "mfapostgres.OTPReplacementContinuationConfig(redacted)" {
		t.Fatal("borrowed owners escaped diagnostic boundary")
	}
	if _, err := json.Marshal(c); err == nil {
		t.Fatal("native owner configuration exported implicitly")
	}
}

// Original-only structural projection for the closed predicate. It supplies no
// admission callbacks, session authentication, Work or factor proof authority.
type otpReplacementOriginalProjection struct {
	TOTPURIPrimary
	original session.Session
}

func (p otpReplacementOriginalProjection) Original() (session.Session, error) { return p.original, nil }

func TestOTPReplacementOriginalSessionFactorPredicateIsExact(t *testing.T) {
	_, in := otpReplacementFixture()
	base := passkeyFactorSession(t)
	spec, _ := base.Bindings()
	vector, _ := spec.Authority.Bindings()
	vector.Passkey = session.OptionalAuthorityBinding{}
	var err error
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	spec.Authentication.Proof.Method = "password"
	spec.Authentication.Proof.Assurance = auth.AssuranceSingleFactor
	spec.Authentication.Proof.Purpose = session.PasswordMFAPrimaryPurpose
	spec.Authentication.Proof.ID = "AAAAAAAAAAAAAAAAAAAABA"
	spec.Authentication.CredentialID = "password-a"
	remember, _ := spec.Remember.Bindings()
	factor, err := session.NewMFAAuthentication(session.MFAAuthenticationSpec{CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: "AAAAAAAAAAAAAAAAAAAABA", ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1}, Method: "otp", FactorID: string(in.Before.ID), EnrollmentVersion: 1, FactorAuthorityVersion: 1, ContinuationVersion: 1, Remember: remember, VerifiedAt: spec.IssuedAt, ValidUntil: spec.Authentication.Proof.ExpiresAt})
	if err != nil {
		t.Fatal(err)
	}
	original, err := session.NewSessionWithPasswordMFA(spec, factor)
	if err != nil {
		t.Fatal(err)
	}
	bound, _ := original.Bindings()
	in.Binding.TenantID, in.Binding.UserID = bound.TenantID, bound.UserID
	in.Record.Original.Proof.SessionID = bound.SessionID
	in.Record.Original.Proof.SessionVersion = bound.Version
	in.Record.Original.CredentialVersion = 1
	p := &totpURIPhase{primary: otpReplacementOriginalProjection{original: original}, pending: &totpURIPending{Replacement: &in}, send: &otpEnrollmentSendState{replacement: &OTPReplacementContinuationConfig{}}}
	b := identity.CommandBinding{TenantID: bound.TenantID, UserID: bound.UserID, ActorID: identity.ActorID(bound.UserID), ActorKind: authorization.SubjectUser, OperationID: otpSendOperation().OperationID, SchemaID: otpSendOperation().SchemaID, SchemaVersion: 1}
	f := kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: otpSendOperation()}
	expected := OTPSessionFactorState{EnrollmentVersion: 1, AuthorityVersion: 1}
	if nativeOTPSessionFactorConsumer(b, f) {
		t.Fatal("ordinary enrollment schema widened without actual owner")
	}
	if !nativeOTPReplacementSessionFactorConsumer(p, b, f, b.UserID, string(in.Before.ID), expected) {
		t.Fatal("retained completed OTP predecessor rejected")
	}
	p.send = nil
	p.otpConfirmation = &otpEnrollmentConfirmationState{sender: &otpEnrollmentSendState{replacement: &OTPReplacementContinuationConfig{}}}
	b.OperationID, b.SchemaID = otpConfirmationOperation().OperationID, otpConfirmationOperation().SchemaID
	f.Operation = otpConfirmationOperation()
	if nativeOTPSessionFactorConsumer(b, f) {
		t.Fatal("ordinary confirmation widened without actual owner")
	}
	if !nativeOTPReplacementSessionFactorConsumer(p, b, f, b.UserID, string(in.Before.ID), expected) {
		t.Fatal("retained completed OTP predecessor rejected for confirmation")
	}
	for name, change := range map[string]func(){
		"foreign-factor":  func() { in.Record.Original.CredentialID = "foreign" },
		"foreign-session": func() { in.Record.Original.Proof.SessionVersion++ },
		"foreign-epoch":   func() { in.Record.FactorAuthorityVersion++ },
		"activated":       func() { p.activated = true },
	} {
		t.Run(name, func(t *testing.T) {
			saved := in
			savedActivated := p.activated
			defer func() { in = saved; p.activated = savedActivated }()
			change()
			if nativeOTPReplacementSessionFactorConsumer(p, b, f, b.UserID, string(in.Before.ID), expected) {
				t.Fatal("changed replacement provenance admitted original factor")
			}
		})
	}
}
