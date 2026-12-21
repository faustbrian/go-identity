package mfapostgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestEmailOTPResetUsesExistingAuthorityFence(t *testing.T) {
	for _, request := range []bool{false, true} {
		t.Run(map[bool]string{true: "request", false: "completion"}[request], func(t *testing.T) {
			op := identity.OTPPasswordResetOperation()
			binding := identity.CommandBinding{TenantID: "tenant", UserID: "user"}
			version := uint64(7)
			if request {
				op = identity.OTPPasswordResetRequestOperation()
				binding.UserID = ""
				version = 0
			}
			binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
			registration := kernel.FeatureRegistration{Operation: op, Contributor: kernel.ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}}
			state, err := requireEmailRecovery(context.Background(), kernel.Work{}, binding, registration, "user", version)
			var unavailable identity.UnavailableError
			if !errors.As(err, &unavailable) || state.Version() != 0 {
				t.Fatalf("selected request=%t did not reach existing current-state fence, or granted state without active Work: %v", request, err)
			}
		})
	}
}

func TestEmailOTPResetFactorAuthoritySelection(t *testing.T) {
	for _, request := range []bool{false, true} {
		for _, mode := range []string{"exact", "wrong contributor", "wrong contract", "wrong contract version", "wrong operation owner", "unknown schema", "unknown schema version", "binding operation", "binding schema", "binding schema version", "foreign user", "missing user", "invalid user", "missing generation"} {
			t.Run(map[bool]string{true: "request", false: "completion"}[request]+"/"+mode, func(t *testing.T) {
				op := identity.OTPPasswordResetOperation()
				binding := identity.CommandBinding{UserID: "user-a"}
				version := uint64(7)
				if request {
					op = identity.OTPPasswordResetRequestOperation()
					binding.UserID = ""
					version = 0
				}
				binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
				registration := kernel.FeatureRegistration{Operation: op, Contributor: kernel.ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}}
				user := identity.UserID("user-a")
				want := false
				switch mode {
				case "exact":
					want = true
				case "wrong contributor":
					registration.Contributor.Owner = "identity/otp/postgres"
				case "wrong contract":
					registration.Contributor.ContractID = "identity.otp.store"
				case "wrong contract version":
					registration.Contributor.Version++
				case "wrong operation owner":
					registration.Operation.Owner = "identity/password"
				case "unknown schema":
					registration.Operation.SchemaID += ".other"
					binding.SchemaID = registration.Operation.SchemaID
				case "unknown schema version":
					registration.Operation.SchemaVersion++
					binding.SchemaVersion++
				case "binding operation":
					binding.OperationID = "identity.password.reset-complete"
				case "binding schema":
					binding.SchemaID += ".other"
				case "binding schema version":
					binding.SchemaVersion++
				case "foreign user":
					binding.UserID = "other-user"
				case "missing user":
					user = ""
				case "invalid user":
					user = "invalid user"
				case "missing generation":
					version = 0
					want = request
				}
				if got := emailOTPRecoveryAuthorityScope(binding, registration, user, version); got != want {
					t.Fatalf("selected factor scope admitted=%t, want %t", got, want)
				}
			})
		}
	}
}

func TestEmailOTPResetPreparationCannotCreateAuthorityWithoutWork(t *testing.T) {
	for _, ctx := range []context.Context{nil, context.Background()} {
		state, err := RequireEmailOTPResetRequestPreparation(ctx, kernel.Work{}, nil, identity.Command{}, "user")
		if err == nil || state.Version() != 0 {
			t.Fatal("request created or exposed factor state without original owner Work")
		}
		state, err = RequireEmailOTPResetPreparation(ctx, kernel.Work{}, nil, identity.Command{}, "user", 7)
		if err == nil || state.Version() != 0 {
			t.Fatal("preparation created or exposed factor state without original owner Work")
		}
	}
}

func TestEmailLinkRecoveryKeepsExistingAuthorityFence(t *testing.T) {
	for _, operation := range []string{"identity.password.reset-request", "identity.password.reset-complete"} {
		binding := identity.CommandBinding{TenantID: "tenant", OperationID: operation}
		registration := kernel.FeatureRegistration{Operation: identity.FeatureOperation{Owner: "identity/password"}, Contributor: kernel.ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}}
		state, err := requireEmailRecovery(context.Background(), kernel.Work{}, binding, registration, "user", 7)
		var unavailable identity.UnavailableError
		if !errors.As(err, &unavailable) || state.Version() != 0 {
			t.Fatal("ordinary recovery changed authority delegation or granted state without Work", err)
		}
		if emailOTPRecoveryAuthorityScope(binding, registration, "user", 7) {
			t.Fatal("ordinary recovery selected the email OTP pending-factor policy")
		}
	}
}
