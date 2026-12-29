package reference

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"maps"
	"reflect"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestSecurityKeyPasswordHistoryAppendsAfterPasswordSuffixes(t *testing.T) {
	base, err := (passwordpg.MigrationSource{}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	catalog := []migrationHistory{{namespace: "identity_password", history: base, owners: make(map[migrations.Version]ModuleID)}}
	for _, step := range base {
		catalog[0].owners[step.Version()] = "identity/password/postgres"
	}
	got, err := securityKeyPasswordHistory(t.Context(), catalog)
	if err != nil || len(got) != 2 {
		t.Fatal("security-key password purpose not appended", err)
	}
	h := got[1]
	if h.namespace != securityKeyPasswordNamespace || len(h.history) != 3 || h.history[0].Version() != securityKeyPasswordVersion || h.history[2].Version() != securityKeyPasswordVersion+2 {
		t.Fatal("security-key password history changed allocation")
	}
	for i, step := range base {
		if got[0].history[i] != step {
			t.Fatal("predecessor bytes changed")
		}
	}
	if again, err := securityKeyPasswordHistory(t.Context(), got); err == nil || again != nil {
		t.Fatal("security-key password history installed twice")
	}
	if none, err := securityKeyPasswordHistory(t.Context(), nil); err == nil || none != nil {
		t.Fatal("security-key password history composed without a password history")
	}
}

// A database that installed the enrollment purpose keeps it in the catalog
// when enrollment is deselected but the history is retained, and only then.
func TestSecurityKeyPasswordHistoryFollowsRetention(t *testing.T) {
	for _, retain := range []bool{false, true} {
		c := featureMigrationConfig{otpSchema: "otp_store", sessionSchema: "session_store", resetSchema: "session_store", global: "deployment"}
		s := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, features: &featureState{migrations: c, securityKeys: true, otpFactorStorage: true, retainSecurityKeyEnrollmentHistory: retain}}}
		catalog, err := s.migrationCatalog(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, h := range catalog {
			found = found || h.namespace == securityKeyPasswordNamespace
		}
		if found != retain {
			t.Fatal("security-key password history did not follow retention", retain)
		}
	}
}

// A database that installed the step-up proof storage keeps version 54 in
// the security-key factor history when the step-up is deselected but its
// history is retained, and only then.
func TestSecurityKeyStepUpHistoryFollowsRetention(t *testing.T) {
	for _, retain := range []bool{false, true} {
		c := featureMigrationConfig{otpSchema: "otp_store", sessionSchema: "session_store", resetSchema: "session_store", global: "deployment"}
		s := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, features: &featureState{migrations: c, securityKeys: true, otpFactorStorage: true, retainSecurityKeyStepUpHistory: retain}}}
		catalog, err := s.migrationCatalog(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, h := range catalog {
			if h.namespace != SecurityKeyMFAMigrationNamespace {
				continue
			}
			for _, step := range h.history {
				found = found || step.Version() == securityKeyStepUpVersion
			}
			if _, owned := h.owners[securityKeyStepUpVersion]; owned != retain {
				t.Fatal("step-up proof storage ownership did not follow retention", retain)
			}
		}
		if found != retain {
			t.Fatal("step-up proof storage history did not follow retention", retain)
		}
	}
}

// A database that installed the removal keeps versions 55 to 57 in the
// security-key factor history when the removal is deselected but its
// history is retained, and only then.
func TestSecurityKeyRemovalHistoryFollowsRetention(t *testing.T) {
	for _, retain := range []bool{false, true} {
		c := featureMigrationConfig{otpSchema: "otp_store", sessionSchema: "session_store", resetSchema: "session_store", passwordSigninSchema: "session_store", global: "deployment"}
		s := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, features: &featureState{migrations: c, securityKeys: true, otpFactorStorage: true, retainSecurityKeyStepUpHistory: true, retainSecurityKeyRemovalHistory: retain}}}
		catalog, err := s.migrationCatalog(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, h := range catalog {
			if h.namespace != SecurityKeyMFAMigrationNamespace {
				continue
			}
			for _, step := range h.history {
				if step.Version() > securityKeyStepUpVersion {
					found++
				}
			}
			if _, owned := h.owners[securityKeyRemovalVersion]; owned != retain {
				t.Fatal("removal history ownership did not follow retention", retain)
			}
		}
		if found != map[bool]int{false: 0, true: 3}[retain] {
			t.Fatal("removal history did not follow retention", retain, found)
		}
		// The removal's session effect brings its disposition history,
		// through the factor-update extension.
		dispositions := false
		for _, h := range catalog {
			if h.namespace == "identity_mfa_recovery_dispositions" {
				dispositions = h.owners[1] == "identity/session/postgres" && h.owners[2] == "identity/session/postgres"
			}
		}
		if dispositions != retain {
			t.Fatal("the removal's session disposition history did not follow retention", retain)
		}
	}
}

// The disable history (versions 58 to 60) follows its retention after the
// removal history, and brings the disable disposition purpose (version 3)
// after the removal's dispositions.
func TestSecurityKeyDisableHistoryFollowsRetention(t *testing.T) {
	for _, retain := range []bool{false, true} {
		c := featureMigrationConfig{otpSchema: "otp_store", sessionSchema: "session_store", resetSchema: "session_store", passwordSigninSchema: "session_store", global: "deployment"}
		s := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, features: &featureState{migrations: c, securityKeys: true, otpFactorStorage: true, retainSecurityKeyStepUpHistory: true, retainSecurityKeyRemovalHistory: true, retainSecurityKeyDisableHistory: retain}}}
		catalog, err := s.migrationCatalog(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, h := range catalog {
			switch h.namespace {
			case SecurityKeyMFAMigrationNamespace:
				for _, step := range h.history {
					if step.Version() > securityKeyRemovalVersion {
						found++
					}
				}
				if _, owned := h.owners[securityKeyDisableCutoverVersion]; owned != retain {
					t.Fatal("disable history ownership did not follow retention", retain)
				}
			case "identity_mfa_recovery_dispositions":
				if _, owned := h.owners[3]; owned != retain || h.owners[2] != "identity/session/postgres" || len(h.history) != map[bool]int{false: 2, true: 3}[retain] {
					t.Fatal("the disable's session disposition history did not follow retention", retain, len(h.history))
				}
			}
		}
		if found != map[bool]int{false: 0, true: 3}[retain] {
			t.Fatal("disable history did not follow retention", retain, found)
		}
	}
}

// A graph that retains the removal history without password sign-in has no
// session schema for the removal's session disposition history, so its
// catalog refuses rather than guessing one.
func TestSecurityKeyRemovalHistoryNeedsPasswordSigninSessions(t *testing.T) {
	c := featureMigrationConfig{otpSchema: "otp_store", sessionSchema: "session_store", resetSchema: "session_store", global: "deployment"}
	s := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, features: &featureState{migrations: c, securityKeys: true, otpFactorStorage: true, retainSecurityKeyStepUpHistory: true, retainSecurityKeyRemovalHistory: true}}}
	var invalid identity.InvalidInputError
	if catalog, err := s.migrationCatalog(t.Context()); !errors.As(err, &invalid) || invalid.Field != "reference_security_key_removal_session_history" || catalog != nil {
		t.Fatal("a removal history without password sign-in sessions was composed", err)
	}
}

// Retaining the step-up history requires SecurityKeys; the retained eraser
// belongs only to a graph that retains the history with the step-up
// deselected, and such a graph that sweeps MFA material must carry it.
func TestSecurityKeyStepUpRetentionKeepsProofsErasable(t *testing.T) {
	retained := &SecurityKeyStepUpRetention{VerificationKeys: map[string]ed25519.PublicKey{"retained-key": ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize)).Public().(ed25519.PublicKey)}}
	malformed := &SecurityKeyStepUpRetention{}
	stepUp := &SecurityKeyStepUpConfiguration{}
	for _, row := range []struct {
		name    string
		c       StoreConfiguration
		cleanup bool
		field   string
	}{
		{"nothing retained", StoreConfiguration{SecurityKeys: &SecurityKeyConfiguration{}}, true, ""},
		{"history without security keys", StoreConfiguration{RetainSecurityKeyStepUpHistory: true}, false, "reference_security_key_step_up_history"},
		{"history, deselected, no cleanup", StoreConfiguration{SecurityKeys: &SecurityKeyConfiguration{}, RetainSecurityKeyStepUpHistory: true}, false, ""},
		{"history, deselected, cleanup, no eraser", StoreConfiguration{SecurityKeys: &SecurityKeyConfiguration{}, RetainSecurityKeyStepUpHistory: true}, true, "reference_security_key_step_up_history_cleanup"},
		{"history, deselected, cleanup, eraser", StoreConfiguration{SecurityKeys: &SecurityKeyConfiguration{RetainedStepUp: retained}, RetainSecurityKeyStepUpHistory: true}, true, ""},
		{"history, composed, cleanup", StoreConfiguration{SecurityKeys: &SecurityKeyConfiguration{StepUp: stepUp}, RetainSecurityKeyStepUpHistory: true}, true, ""},
		{"eraser beside the composed step-up", StoreConfiguration{SecurityKeys: &SecurityKeyConfiguration{StepUp: stepUp, RetainedStepUp: retained}, RetainSecurityKeyStepUpHistory: true}, true, "reference_security_key_retained_step_up"},
		{"eraser without the retained history", StoreConfiguration{SecurityKeys: &SecurityKeyConfiguration{RetainedStepUp: retained}}, true, "reference_security_key_retained_step_up"},
		{"malformed eraser keys without anonymization", StoreConfiguration{SecurityKeys: &SecurityKeyConfiguration{RetainedStepUp: malformed}, RetainSecurityKeyStepUpHistory: true}, false, "reference_security_key_retained_step_up"},
	} {
		err := validateSecurityKeyStepUpRetention(row.c, row.cleanup)
		var invalid identity.InvalidInputError
		if row.field == "" && err != nil || row.field != "" && (!errors.As(err, &invalid) || invalid.Field != row.field) {
			t.Fatal(row.name, err)
		}
	}
	if eraser, err := securityKeyStepUpProofEraser(StoreConfiguration{SecurityKeys: &SecurityKeyConfiguration{RetainedStepUp: malformed}}); !errors.As(err, new(identity.InvalidInputError)) || eraser != nil {
		t.Fatal("a retained eraser was built without verification keys", err)
	}
	if eraser, err := securityKeyStepUpProofEraser(StoreConfiguration{SecurityKeys: &SecurityKeyConfiguration{RetainedStepUp: retained}}); err != nil || eraser == nil {
		t.Fatal("well-formed retained keys built no eraser", err)
	}
}

// The security-key factor history is keyed on the factor-references ledger:
// identity_mfa steps past its immutable prefix (email-change, trusted-device
// revoke and organization-action proofs, whose versions overlap
// identity_mfa_otp) neither refuse the history nor change it. Every step,
// checksum, owner and guard matches the history the old concatenated base
// produced for a plain identity_mfa, so deployed ledgers still verify.
func TestSecurityKeyMFAHistoryKeysOnFactorReferences(t *testing.T) {
	c := featureMigrationConfig{otpSchema: "otp_store", sessionSchema: "session_store", resetSchema: "session_store", global: "deployment"}
	s := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, features: &featureState{migrations: c, securityKeys: true, otpFactorStorage: true, retainSecurityKeyStepUpHistory: true}}}
	catalog, err := s.migrationCatalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var plain []migrationHistory
	var identityMFA, references []migrations.Migration
	for _, h := range catalog {
		switch h.namespace {
		case "identity_mfa":
			identityMFA = h.history
			plain = append(plain, h)
		case "identity_mfa_otp":
			references = h.history
			plain = append(plain, h)
		}
	}
	if len(plain) != 2 {
		t.Fatal("the catalog lacks the identity_mfa and identity_mfa_otp histories")
	}
	want, err := securityKeyMFAHistory(t.Context(), plain, true, false, false)
	if err != nil {
		t.Fatal(err)
	}
	// The old base concatenated the whole identity_mfa history; for a plain
	// identity_mfa it was ordered and produced this exact suffix.
	old, err := (mfapg.SecurityKeyStepUpMigrationSource{Base: mfapg.SecurityKeyActivationRequestMigrationSource{Base: mfapg.SecurityKeyFactorMigrationSource{Base: mfapg.SecurityKeyEnrollmentMigrationSource{
		Base: fixedMigrationSource(append(slices.Clone(identityMFA), references...)), Version: securityKeyEnrollmentVersion},
		IndexVersion: securityKeyIndexVersion, Version: securityKeyFactorVersion}, Version: securityKeyActivationRequestVersion}, Version: securityKeyStepUpVersion}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	same := func(a, b []migrations.Migration) bool {
		if len(a) != len(b) {
			return false
		}
		for i := range a {
			if a[i].Version() != b[i].Version() || a[i].Name() != b[i].Name() || a[i].Checksum() != b[i].Checksum() || a[i].TransactionMode() != b[i].TransactionMode() {
				return false
			}
		}
		return true
	}
	if !same(want.history, old[len(identityMFA)+len(references):]) {
		t.Fatal("the security-key history changed from the one deployed ledgers recorded")
	}
	// identity_mfa_otp is now built on identity_mfa's immutable prefix too;
	// its steps match the ones the whole plain identity_mfa produced.
	oldReferences, err := mfaOTPFactorHistory(t.Context(), []migrationHistory{{namespace: "identity_mfa", history: identityMFA}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !same(references, oldReferences.history) || !maps.Equal(catalogOTPOwners(catalog), oldReferences.owners) || !reflect.DeepEqual(catalogOTPGuards(catalog), oldReferences.guards) {
		t.Fatal("the factor-reference history changed from the one deployed ledgers recorded")
	}
	extended, err := (mfapg.EmailChangeFactorMigrationSource{Base: fixedMigrationSource(identityMFA), Version: 13}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if extended, err = (mfapg.TrustedDeviceRevokeFactorMigrationSource{Base: fixedMigrationSource(extended), Version: 14, ValidationVersion: 15, CutoverVersion: 16}).Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	if extended, err = (mfapg.OrganizationActionFactorMigrationSource{Base: fixedMigrationSource(extended), Version: 17, ValidationVersion: 18, CutoverVersion: 19}).Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	got, err := securityKeyMFAHistory(t.Context(), []migrationHistory{{namespace: "identity_mfa", history: extended}, {namespace: "identity_mfa_otp", history: references}}, true, false, false)
	if err != nil {
		t.Fatal("identity_mfa's later steps refused the security-key history", err)
	}
	if !same(got.history, want.history) || !maps.Equal(got.owners, want.owners) || !reflect.DeepEqual(got.guards, want.guards) {
		t.Fatal("identity_mfa's later steps changed the security-key history")
	}
	// The removal appends exactly versions 55 to 57 after the unchanged
	// step-up history, each owned and the expand and effect steps guarded.
	removal, err := securityKeyMFAHistory(t.Context(), plain, true, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(removal.history) != len(want.history)+3 || !same(removal.history[:len(want.history)], want.history) {
		t.Fatal("the removal changed the shipped security-key history")
	}
	for i, name := range []string{"identity_mfa_security_key_step_up_targets", "identity_mfa_security_key_step_up_targets_validate", "identity_mfa_security_key_factor_update_effects"} {
		step := removal.history[len(want.history)+i]
		if step.Version() != securityKeyStepUpVersion+migrations.Version(i+1) || step.Name() != name || step.TransactionMode() == migrations.TransactionModeNone || removal.owners[step.Version()] != "identity/mfa/postgres" {
			t.Fatal("the removal history is not versions 55 to 57", step.Version(), step.Name())
		}
	}
	guarded := map[migrations.Version]bool{}
	for _, g := range removal.guards {
		guarded[g.version] = true
	}
	if !guarded[securityKeyStepUpTargetVersion] || guarded[securityKeyStepUpTargetValidateVersion] || !guarded[securityKeyRemovalVersion] {
		t.Fatal("the removal history's guards are not the expand and effect steps", guarded)
	}
	if _, err := securityKeyMFAHistory(t.Context(), plain, false, true, false); err == nil {
		t.Fatal("the removal history was built without the step-up history it extends")
	}
	// The disable appends exactly versions 58 to 60 after the unchanged
	// removal history; only the expand step is guarded, by the object the
	// cutover keeps.
	disable, err := securityKeyMFAHistory(t.Context(), plain, true, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(disable.history) != len(removal.history)+3 || !same(disable.history[:len(removal.history)], removal.history) {
		t.Fatal("the disable changed the shipped removal history")
	}
	for i, name := range []string{"identity_mfa_security_key_disable", "identity_mfa_security_key_disable_validate", "identity_mfa_security_key_disable_cutover"} {
		step := disable.history[len(removal.history)+i]
		if step.Version() != securityKeyRemovalVersion+migrations.Version(i+1) || step.Name() != name || step.TransactionMode() == migrations.TransactionModeNone || disable.owners[step.Version()] != "identity/mfa/postgres" {
			t.Fatal("the disable history is not versions 58 to 60", step.Version(), step.Name())
		}
	}
	guarded = map[migrations.Version]bool{}
	for _, g := range disable.guards {
		guarded[g.version] = true
	}
	if !guarded[securityKeyDisableVersion] || guarded[securityKeyDisableValidateVersion] || guarded[securityKeyDisableCutoverVersion] {
		t.Fatal("the disable history's guards are not the expand step", guarded)
	}
	if _, err := securityKeyMFAHistory(t.Context(), plain, true, false, true); err == nil {
		t.Fatal("the disable history was built without the removal history it extends")
	}
}

// catalogOTPOwners and catalogOTPGuards return the catalog's
// identity_mfa_otp owners and guards.
func catalogOTPOwners(catalog []migrationHistory) map[migrations.Version]ModuleID {
	for _, h := range catalog {
		if h.namespace == "identity_mfa_otp" {
			return h.owners
		}
	}
	return nil
}

func catalogOTPGuards(catalog []migrationHistory) []migrationGuard {
	for _, h := range catalog {
		if h.namespace == "identity_mfa_otp" {
			return h.guards
		}
	}
	return nil
}
