package mfapostgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// PhoneOTPContinuationMigrationSource appends only the selected phone-OTP
// continuation origin. Base must contain the complete, ordered native
// continuation/origin history; known installed purposes are retained exactly.
// Allocate both versions permanently after Base. Expansion replaces only the
// known predecessor CHECK with an extended NOT VALID check under a 5s lock
// timeout; validation scans retained rows in its separate transaction. Install
// both before selecting phone-OTP MFA. Neither step rewrites/backfills rows,
// resets attempts or changes old migration bytes. Runtime rollback may retain
// this additive origin; no destructive down migration is provided.
type PhoneOTPContinuationMigrationSource struct {
	Base                       migrations.Source
	Version, ValidationVersion migrations.Version
}

// Load is pure and copies forward-only history. Missing, substituted, unordered
// or duplicate origin history fails closed. It preserves cancellation/Base
// errors and is concurrent-safe when Base is safe. It owns no runner or IO.
func (s PhoneOTPContinuationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, invalidAuthority()
	}
	history, err := (ContinuationMigrationSource{Base: s.Base, Version: s.Version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	history = history[:len(history)-1]
	constraint, purposes, err := phoneOTPContinuationPredecessor(ctx, history)
	if err != nil {
		return nil, err
	}
	expansion := "SET LOCAL lock_timeout = '5s';\nALTER TABLE identity_mfa.continuations DROP CONSTRAINT " + constraint + ", ADD CONSTRAINT continuations_origin_purpose_phone_otp_v1 CHECK(origin_purpose IN(" + purposes + ",'identity.phone.signin')) NOT VALID;\n"
	for _, stage := range []struct {
		version migrations.Version
		name    string
		sql     string
	}{
		{s.Version, "identity_mfa_phone_otp_continuations_expand", expansion},
		{s.ValidationVersion, "identity_mfa_phone_otp_continuations_validate", "SET LOCAL lock_timeout = '5s';\nALTER TABLE identity_mfa.continuations VALIDATE CONSTRAINT continuations_origin_purpose_phone_otp_v1;\n"},
	} {
		step, err := migrations.NewMigration(stage.version, stage.name, migrations.TransactionModeDefault, stage.sql, "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		history = append(history, step)
	}
	return history, nil
}

func phoneOTPContinuationPredecessor(ctx context.Context, history []migrations.Migration) (string, string, error) {
	constraint := ""
	var purposes []string
	var previous migrations.Version
	var password, verification, username, phone, passkey bool
	for _, step := range history {
		if step.Version() <= previous {
			return "", "", invalidAuthority()
		}
		previous = step.Version()
		var expected migrations.Source
		var expectedSQL string
		// Reuse each native source's pure SQL generator rather than duplicating
		// its predecessor-dependent purpose list. This synthetic Base generates
		// SQL only; it is never installed or used as migration/authentication proof.
		generatorBase := MigrationSource{Version: 1}
		switch step.Name() {
		case "identity_mfa_continuations":
			if constraint != "" {
				return "", "", invalidAuthority()
			}
			expectedSQL = continuationSQL
			constraint = "continuations_origin_purpose_check"
			purposes = []string{"'identity.magic-link.consume'"}
		case "identity_mfa_password_continuations":
			if constraint == "" || password || verification || username || phone || passkey {
				return "", "", invalidAuthority()
			}
			expectedSQL = passwordContinuationSQL
			password = true
			purposes = append(purposes, "'identity.password.signin'")
		case "identity_mfa_verification_continuations":
			if !password || verification || username || phone || passkey {
				return "", "", invalidAuthority()
			}
			expectedSQL = verificationContinuationSQL
			verification = true
			constraint = "continuations_origin_purpose_v2"
			purposes = append(purposes, "'identity.email.verification-signin'")
		case "identity_mfa_username_continuations":
			if !password || username || phone || passkey {
				return "", "", invalidAuthority()
			}
			expected = UsernameContinuationMigrationSource{Base: generatorBase, Version: 2, VerificationSignin: verification}
			username = true
			constraint = "continuations_origin_purpose_username_v1"
			purposes = append(purposes, "'identity.username.signin'")
		case "identity_mfa_phone_continuations":
			if !password || phone || passkey {
				return "", "", invalidAuthority()
			}
			expected = PhoneContinuationMigrationSource{Base: generatorBase, Version: 2, VerificationSignin: verification, UsernameSignin: username}
			phone = true
			constraint = "continuations_origin_purpose_phone_v1"
			purposes = append(purposes, "'identity.phone.password-signin'")
		case "identity_mfa_passkey_continuations":
			if constraint == "" || passkey {
				return "", "", invalidAuthority()
			}
			expected = PasskeyContinuationMigrationSource{Base: generatorBase, Version: 2, PasswordSignin: password, VerificationSignin: verification, UsernameSignin: username, PhoneSignin: phone}
			passkey = true
			constraint = "continuations_origin_purpose_passkey_v1"
			purposes = append(purposes, "'identity.passkey.signin-verify'")
		case "identity_mfa_phone_otp_continuations_expand", "identity_mfa_phone_otp_continuations_validate":
			return "", "", invalidAuthority()
		default:
			if strings.Contains(step.UpSQL(), "continuations_origin_purpose") {
				return "", "", invalidAuthority()
			}
			continue
		}
		if expected != nil {
			generated, err := expected.Load(ctx)
			if err != nil {
				return "", "", err
			}
			expectedSQL = generated[len(generated)-1].UpSQL()
		}
		if step.UpSQL() != expectedSQL || step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
			return "", "", invalidAuthority()
		}
	}
	if constraint == "" {
		return "", "", invalidAuthority()
	}
	return constraint, strings.Join(purposes, ","), nil
}
