package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

func singleFactorRotationComposition(t *testing.T) (*database.Pool, RotationExecutorConfig, MagicLinkAdmissionConfig, OTPAdmissionConfig) {
	t.Helper()
	request, repository, _ := otpRotationFixture(t)
	command, _ := request.Command()
	rotation, _ := command.Rotation()
	s, _ := rotation.Source.Bindings()
	now := s.LastActivityAt.Add(2 * time.Minute)
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	reader, err := session.NewProfileSessionService(rotationObservation{Session: rotation.Source, Current: s.Authority, Active: true, ReadStartedAt: now, ValidUntil: now.Add(20 * time.Second)}, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: s.Audience, Clock: sessionReadClock(func() time.Time { return now }), MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}}, session.AuthenticationOTP, "single-factor-rotation")
	if err != nil {
		t.Fatal(err)
	}
	// StartupLazy with no minimum connections owns no database connection. The
	// public constructors and native admission below perform no primary reads.
	pool, err := database.Connect(t.Context(), database.Config{DSN: "postgres://127.0.0.1:1/identity_test?sslmode=disable", StartupPolicy: database.StartupLazy, MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	config := RotationExecutorConfig{Sessions: reader, Execution: IssueExecutorConfig{Repository: Config{Schema: "session_store", MaximumDuration: time.Second}, Profile: *repository.issueAdmission, Coordinator: kernel.CoordinatorConfig{MaximumDuration: time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}}, Authorization: issueDecision(func(_ context.Context, caller authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: caller.PolicyRevision}, nil
	}), Clock: clock.System{}, PolicyID: "rotation-policy", PolicyVersion: 1, AuditRetentionVersion: 1}}
	return pool, config, MagicLinkAdmissionConfig(*repository.rotationOTP), *repository.rotationOTP
}

func TestSingleFactorRotationConstructorRequiresBothExactProfiles(t *testing.T) {
	pool, config, magicLink, otp := singleFactorRotationComposition(t)
	executor, err := NewSingleFactorRotationExecutor(pool, config, magicLink, otp)
	if err != nil || executor == nil || executor.sessions != config.Sessions || executor.owned.native.rotationMagicLink == nil || executor.owned.native.rotationOTP == nil {
		t.Fatal("explicit dual-profile constructor did not retain both native owners", err)
	}
	for _, method := range []string{"magic-link", "otp"} {
		for _, mismatch := range []string{"zero", "invalid", "deployment", "namespace", "audience"} {
			t.Run(method+"/"+mismatch, func(t *testing.T) {
				changed := otp
				switch mismatch {
				case "zero":
					changed = OTPAdmissionConfig{}
				case "invalid":
					changed.Audience = "contains space"
				case "deployment":
					changed.GlobalAuthorityID = "other-deployment"
				case "namespace":
					changed.PolicyNamespace = "other-users"
				case "audience":
					changed.Audience = "other-service"
				}
				linkProfile, otpProfile := magicLink, otp
				if method == "magic-link" {
					linkProfile = MagicLinkAdmissionConfig(changed)
				} else {
					otpProfile = changed
				}
				got, err := NewSingleFactorRotationExecutor(pool, config, linkProfile, otpProfile)
				if got != nil || !errors.Is(err, session.ErrInvalidInput) {
					t.Fatal("missing, invalid or foreign native profile admitted", err)
				}
			})
		}
	}
	for _, incomplete := range []struct {
		name   string
		pool   *database.Pool
		config RotationExecutorConfig
	}{
		{"pool", nil, config},
		{"reader", pool, RotationExecutorConfig{Execution: config.Execution}},
		{"execution", pool, RotationExecutorConfig{Sessions: config.Sessions}},
	} {
		t.Run(incomplete.name, func(t *testing.T) {
			if got, err := NewSingleFactorRotationExecutor(incomplete.pool, incomplete.config, magicLink, otp); got != nil || err == nil {
				t.Fatal("dual profile weakened existing composition requirements")
			}
		})
	}
}

func TestSingleFactorRotationNativeMethodsRemainExplicitAndIsolated(t *testing.T) {
	pool, config, magicLink, otp := singleFactorRotationComposition(t)
	linkRequest, _, linkPlan := magicLinkRotationFixture(t)
	otpRequest, _, otpPlan := otpRotationFixture(t)
	password, passwordCommand, _ := identifierSessionFixture(t)
	p, _ := password.Bindings()
	vector, _ := p.Authority.Bindings()
	keys, err := kernel.KernelAuthorityKeys(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: otp.GlobalAuthorityID, TenantID: p.TenantID}, p.UserID)
	if err != nil {
		t.Fatal(err)
	}
	vector.Global.ScopeKey, vector.Tenant.ScopeKey, vector.User.ScopeKey, vector.Identifier.ScopeKey, vector.Credential.ScopeKey = keys.Global, keys.Tenant, keys.User, keys.Identifier, keys.Credential
	p.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	password, err = session.NewSession(p)
	if err != nil {
		t.Fatal(err)
	}
	binding := passwordCommand.Binding
	binding.RecordID = p.SessionID
	constructors := []struct {
		name        string
		link, otp   bool
		constructor func() (*RotationExecutor, error)
	}{
		{"default", false, false, func() (*RotationExecutor, error) { return NewRotationExecutor(pool, config) }},
		{"magic-link", true, false, func() (*RotationExecutor, error) { return NewMagicLinkRotationExecutor(pool, config, magicLink) }},
		{"otp", false, true, func() (*RotationExecutor, error) { return NewOTPRotationExecutor(pool, config, otp) }},
		{"both", true, true, func() (*RotationExecutor, error) {
			return NewSingleFactorRotationExecutor(pool, config, magicLink, otp)
		}},
	}
	for _, selected := range constructors {
		t.Run(selected.name, func(t *testing.T) {
			executor, err := selected.constructor()
			if err != nil {
				t.Fatal(err)
			}
			native := executor.owned.native
			if admission, err := native.rotationRecordAdmission(password, binding); err != nil || admission.credential == nil || admission.identifier != nil {
				t.Fatal("explicit possession profiles changed default password authority", err)
			}
			for _, method := range []struct {
				name    string
				request session.RotationRequest
				plan    kernel.CommandPlan
				allowed bool
			}{{"magic-link", linkRequest, linkPlan, selected.link}, {"otp", otpRequest, otpPlan, selected.otp}} {
				t.Run(method.name, func(t *testing.T) {
					command, _ := method.request.Command()
					rotation, _ := command.Rotation()
					admission, err := native.rotationRecordAdmission(rotation.Source, rotation.Binding)
					if (err == nil) != method.allowed {
						t.Fatal("native method selection changed", err)
					}
					if method.allowed && (admission.credential != nil || admission.identifier == nil) {
						t.Fatal("verified-email provenance became a password credential")
					}
					mapped, err := MapRotationRequest(method.request)
					if err != nil {
						t.Fatal(err)
					}
					if err := native.ValidateFeatureCommand(mapped, method.plan); (err == nil) != method.allowed {
						t.Fatal("native rotation plan used another method's selection", err)
					}
					if method.allowed {
						isolated := *native
						if method.name == "magic-link" {
							isolated.rotationMagicLink = nil
						} else {
							isolated.rotationOTP = nil
						}
						if _, err := isolated.rotationRecordAdmission(rotation.Source, rotation.Binding); err == nil {
							t.Fatal("native method fell back to the other configured owner")
						}
					}
				})
			}
		})
	}
}
