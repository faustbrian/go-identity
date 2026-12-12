package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestVerificationOwnerStatusKeepsOriginalActiveUserEpoch(t *testing.T) {
	binding := identity.CommandBinding{TenantID: "tenant-a", UserID: "user-a"}
	snapshot := verificationSnapshot{UserStatus: identity.StatusActive, UserVersion: 9, UserSecurity: 7}
	status, err := snapshot.activeUserStatus(binding)
	expected := identity.UserStatusRecord{User: identity.User{TenantID: binding.TenantID, ID: binding.UserID, Status: identity.StatusActive, Version: 9}, AuthorityVersion: 7}
	if err != nil || status != expected {
		t.Fatal("active verification lost original owner versions before the locked native guard", err)
	}
}

func TestVerificationOwnerStatusClassifiesKnownInactiveAsNativeDenial(t *testing.T) {
	for _, state := range []identity.Status{identity.StatusBanned, identity.StatusSuspended, identity.StatusDeleted, identity.StatusAnonymized} {
		t.Run(string(state), func(t *testing.T) {
			binding := identity.CommandBinding{TenantID: "tenant-a", UserID: "user-a"}
			snapshot := verificationSnapshot{UserStatus: state, UserVersion: 9, UserSecurity: 7}
			status, err := snapshot.activeUserStatus(binding)
			var denied identity.ForbiddenError
			if !errors.As(err, &denied) || status != (identity.UserStatusRecord{}) {
				t.Fatal("known inactive owner was passed to an active-only Work guard instead of native denial", err)
			}
			if !errors.Is(nativeError(context.Background(), err), apikey.ErrDenied) {
				t.Fatal("native owner denial was classified as a source outage")
			}
		})
	}
}

func TestVerificationOwnerStatusKeepsMalformedSnapshotsUnavailable(t *testing.T) {
	for _, malformed := range []string{"unknown-status", "zero-user-version", "zero-authority-version", "missing-user", "invalid-tenant"} {
		t.Run(malformed, func(t *testing.T) {
			binding := identity.CommandBinding{TenantID: "tenant-a", UserID: "user-a"}
			snapshot := verificationSnapshot{UserStatus: identity.StatusBanned, UserVersion: 9, UserSecurity: 7}
			switch malformed {
			case "unknown-status":
				snapshot.UserStatus = "unknown"
			case "zero-user-version":
				snapshot.UserVersion = 0
			case "zero-authority-version":
				snapshot.UserSecurity = 0
			case "missing-user":
				binding.UserID = ""
			case "invalid-tenant":
				binding.TenantID = "invalid tenant"
			}
			status, err := snapshot.activeUserStatus(binding)
			var unavailable identity.UnavailableError
			if !errors.As(err, &unavailable) || status != (identity.UserStatusRecord{}) {
				t.Fatal("malformed authority was converted into a conclusive owner denial", err)
			}
			if !errors.As(nativeError(context.Background(), err), &unavailable) {
				t.Fatal("malformed owner snapshot lost its source-unavailable classification")
			}
		})
	}
}

func TestVerificationOwnerStatusKeepsDependencyAndContextFailuresDistinct(t *testing.T) {
	for _, dependency := range []error{&pgconn.PgError{Code: "08006"}, identity.UnavailableError{}, identity.InvalidInputError{Field: "work"}} {
		var unavailable identity.UnavailableError
		if !errors.As(nativeError(context.Background(), dependency), &unavailable) {
			t.Fatal("native storage or malformed-work failure was mistaken for owner denial")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(nativeError(ctx, identity.ForbiddenError{}), context.Canceled) {
		t.Fatal("known inactive owner hid caller cancellation")
	}
}
