package postgres

import (
	"encoding/binary"
	"encoding/hex"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

// PrepareCommandCounters adds a closed native counter projection to an existing
// protected feature command. Subject is trusted server-resolved input, not an
// HTTP request: subject/actor/resource must equal the command's canonical binding.
// Exact native SSO directory-sync-start instead derives its stable resource
// through risk.DirectorySyncStartCounterResource from the command's trusted
// directory.organization-id, directory.source-id and directory.provider-id text
// fields, never its per-command generation RecordID. No other schema may opt in.
// PrimaryTime is supplied primary UTC microsecond time; reservation rechecks it
// without renewal. Raw network/session values stay only in the opaque command,
// not persisted columns or the frozen plan. This pure method grants no allowance,
// authorization or commitment. The feature owner must validate its own schema
// including these reserved fields. Zero/disabled repository fails redacted.
func (r *Repository) PrepareCommandCounters(c identity.Command, subject risk.Subject, primaryTime time.Time) (identity.Command, identitypostgres.CommandCounterPlan, error) {
	return r.prepareCommandCounters(c, subject, "", "", primaryTime)
}

// PreparePasskeySignupCommandCounters selects only the two anonymous native
// passkey signup schemas. The browser target comes from the original binding,
// never a caller-selected counter field. Subject contains only trusted Network
// and Device. Canonical CredentialMutation limits, denial and reservation phase
// are unchanged. The native passkey owner must authenticate original browser
// custody and protocol facts before reservation and commit account/credential/
// session effects atomically. Pure preparation grants none of that authority.
// Install PasskeySignupCounterMigrationSource before reserving this profile.
func (r *Repository) PreparePasskeySignupCommandCounters(c identity.Command, subject risk.Subject, at time.Time) (identity.Command, identitypostgres.CommandCounterPlan, error) {
	s, ok := c.Feature()
	if !ok || !anonymousPasskeySignupCounter(s) {
		return identity.Command{}, identitypostgres.CommandCounterPlan{}, risk.ErrInvalidCounterCommand
	}
	return r.prepareCommandCounterProfile(c, subject, "", "", at, true)
}

func nativePasskeySignupCounterAction(action risk.Action) bool {
	return action == "identity.passkey.register-options" || action == "identity.passkey.register-verify"
}

func anonymousPasskeySignupCounter(s identity.FeatureCommandSpec) bool {
	op := identity.FeatureOperation{Owner: "passkey", OperationID: s.Operation.OperationID, SchemaID: s.Operation.OperationID + ".signup-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	return nativePasskeySignupCounterAction(risk.Action(s.Operation.OperationID)) && s.Operation == op && s.Binding.ValidateFor(op) == nil && s.Binding.ActorKind == authorization.SubjectServiceAccount
}

// PrepareVerificationCommandCounters selects only the core's sessionless
// registration-link lane. The native email owner must authenticate capabilityID
// and subject.User from the original signed grant, preserve its exact command
// and callback intent, and match this ID to its capability consumption plan.
// Only identity.email.verification-confirm accepts this profile; no session is
// fabricated. Network is trusted transport input. Install the separately
// allocated VerificationCounterMigrationSource before reservation. This pure
// preparation performs no IO, grants no proof validation/allowance and returns
// zero on error. Existing PrepareCommandCounters retains session semantics.
func (r *Repository) PrepareVerificationCommandCounters(c identity.Command, subject risk.Subject, capabilityID string, primaryTime time.Time) (identity.Command, identitypostgres.CommandCounterPlan, error) {
	s, ok := c.Feature()
	if !ok || s.Operation.Owner != "identity/email" || s.Binding.OperationID != "identity.email.verification-confirm" || capabilityID == "" {
		return identity.Command{}, identitypostgres.CommandCounterPlan{}, risk.ErrInvalidCounterCommand
	}
	return r.prepareCommandCounters(c, subject, capabilityID, "", primaryTime)
}

// PrepareEmailChangeCommandCounters selects only the managed-v1 change-confirm
// profile. Signed original user/grant and trusted network must be conserved.
// Install EmailChangeCounterMigrationSource; no live session is inferred. This
// is pure preparation, not allowance, proof authentication or consumption.
func (r *Repository) PrepareEmailChangeCommandCounters(c identity.Command, subject risk.Subject, capabilityID string, primaryTime time.Time) (identity.Command, identitypostgres.CommandCounterPlan, error) {
	s, ok := c.Feature()
	op := identity.FeatureOperation{Owner: "identity/email", OperationID: "identity.email.change-confirm", SchemaID: "identity.email.change-confirm.managed-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if !ok || s.Operation != op || capabilityID == "" {
		return identity.Command{}, identitypostgres.CommandCounterPlan{}, risk.ErrInvalidCounterCommand
	}
	return r.prepareCommandCounters(c, subject, capabilityID, "", primaryTime)
}

// PrepareMFACompletionCommandCounters selects only anonymous native TOTP/OTP/recovery
// or trusted-device login completion. It binds the signed continuation subject
// and child plan without inventing a session or changing command user ownership.
// Preserve opaque code/cookie custody. The actual reservation/current checks
// compare this projection to sealed coordinator-owned completion scope; pure
// preparation alone grants no factor, proof, allowance or mutation authority.
func (r *Repository) PrepareMFACompletionCommandCounters(c identity.Command, subject risk.Subject, child identitypostgres.CapabilityPlan, completion identitypostgres.MFACompletionPlan, at time.Time) (identity.Command, identitypostgres.CommandCounterPlan, error) {
	s, ok := c.Feature()
	_, hasCode := c.OneTimeCode()
	validInput := hasCode
	if ok && s.Operation.OperationID == "identity.mfa.recovery-use" {
		_, validInput = c.RecoveryCode()
	} else if ok && s.Operation.OperationID == "identity.mfa.trusted-device-use" {
		_, recovery := c.RecoveryCode()
		validInput = !hasCode && !recovery
	}
	_, cookie := c.PreAuthCookie()
	if !ok || !anonymousMFACounter(s) || !validInput || !cookie || subject.User != string(completion.UserID) || completion.UserID == "" || child.Purpose != "identity.mfa.complete" || child.MaxUses != 1 || child.CapabilityID != string(completion.ID) || completion.ScopeDigest == ([32]byte{}) || completion.PolicyVersion == 0 || completion.FactorVersion == 0 || completion.ContinuationVersion == 0 {
		return identity.Command{}, identitypostgres.CommandCounterPlan{}, risk.ErrInvalidCounterCommand
	}
	return r.prepareCommandCounters(c, subject, child.CapabilityID, completion.UserID, at)
}

// PrepareMFALoginSendCommandCounters selects the closed anonymous OTP-send
// lane. The registered native MFA owner must authenticate the resolved user,
// original signed child, confirmed factor and consumed-primary browser before
// charging. Reservation and current checks compare this projection to that
// exact owner's source; pure preparation is not authentication or allowance.
// The browser dimension uses the immutable original AnonymousFlowID, never a
// new child or a fabricated session. Original cookie custody is retained and
// journal UserID remains empty. Cancellation/IO and mutation belong to execution.
func (r *Repository) PrepareMFALoginSendCommandCounters(c identity.Command, subject risk.Subject, at time.Time) (identity.Command, identitypostgres.CommandCounterPlan, error) {
	s, ok := c.Feature()
	_, cookie := c.PreAuthCookie()
	_, code := c.OneTimeCode()
	_, recovery := c.RecoveryCode()
	if !ok || !anonymousMFASendCounter(s) || !cookie || code || recovery || subject.User == "" {
		return identity.Command{}, identitypostgres.CommandCounterPlan{}, risk.ErrInvalidCounterCommand
	}
	return r.prepareCommandCounters(c, subject, "", identity.UserID(subject.User), at)
}

func anonymousMFASendCounter(s identity.FeatureCommandSpec) bool {
	if s.Operation != (identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.otp-send", SchemaID: "mfa-otp-send", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}) || s.Binding.UserID != "" || s.Binding.AnonymousFlowID == "" {
		return false
	}
	_, err := identity.ParseCommandID(s.Binding.RecordID)
	return err == nil
}

func anonymousMFACounter(s identity.FeatureCommandSpec) bool {
	operation, schema := "identity.mfa.totp-verify", "mfa-totp-verify"
	if s.Operation.OperationID == "identity.mfa.recovery-use" {
		operation, schema = "identity.mfa.recovery-use", "mfa-recovery-use"
	} else if s.Operation.OperationID == "identity.mfa.otp-verify" {
		operation, schema = "identity.mfa.otp-verify", "mfa-otp-verify"
	} else if s.Operation.OperationID == "identity.mfa.trusted-device-use" {
		operation, schema = "identity.mfa.trusted-device-use", "mfa-trusted-device-use"
	}
	return s.Operation == (identity.FeatureOperation{Owner: "identity/mfa", OperationID: operation, SchemaID: schema, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}) && s.Binding.UserID == "" && s.Binding.AnonymousFlowID != "" && s.Binding.RecordID == ""
}

// Upgrade authenticates a permanent target but disposes the distinct guest.
// Its credential-mutation budget must stay on that original guest and session,
// not move to the target when command ownership changes. This exact tuple does
// not admit arbitrary cross-subject mutation or a caller-authored resolution.
func anonymousUpgradeCounter(s identity.FeatureCommandSpec) bool {
	op := identity.FeatureOperation{Owner: "identity/anonymous", OperationID: "identity.anonymous.upgrade", SchemaID: "identity.anonymous.upgrade.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	_, err := identity.ParseSubjectID(s.Binding.RecordID)
	return s.Operation == op && s.Binding.ValidateFor(op) == nil && s.Binding.RecordID != string(s.Binding.UserID) && string(s.Binding.ActorID) == string(s.Binding.UserID) && err == nil
}

func (r *Repository) prepareCommandCounters(c identity.Command, subject risk.Subject, capabilityID string, resolvedUser identity.UserID, primaryTime time.Time) (identity.Command, identitypostgres.CommandCounterPlan, error) {
	return r.prepareCommandCounterProfile(c, subject, capabilityID, resolvedUser, primaryTime, false)
}

func (r *Repository) prepareCommandCounterProfile(c identity.Command, subject risk.Subject, capabilityID string, resolvedUser identity.UserID, primaryTime time.Time, passkeySignup bool) (identity.Command, identitypostgres.CommandCounterPlan, error) {
	fail := func() (identity.Command, identitypostgres.CommandCounterPlan, error) {
		return identity.Command{}, identitypostgres.CommandCounterPlan{}, risk.ErrInvalidCounterCommand
	}
	s, ok := counterCommandFeature(c)
	if !ok || r == nil || r.counters == nil {
		return fail()
	}
	if s.Operation == identity.RequiredPasswordChangeOperation() && capabilityID == "" || capabilityID != "" && s.Operation.OperationID == "identity.password.change" && s.Operation != identity.RequiredPasswordChangeOperation() {
		return fail()
	}
	for _, f := range s.Fields {
		if strings.HasPrefix(f.Name, "counter.") {
			return fail()
		}
	}
	scope := risk.Context{Tenant: string(s.Binding.TenantID), Operation: risk.Action(s.Binding.OperationID), Attempt: string(s.Binding.CommandID)}
	admission, e := r.counters.Policy.Admit(scope.Operation)
	if e != nil {
		return fail()
	}
	user := string(s.Binding.UserID)
	if s.Operation.OperationID == "identity.anonymous.upgrade" {
		if !anonymousUpgradeCounter(s) {
			return fail()
		}
		user = s.Binding.RecordID
	}
	if admission.Profile.Class == risk.CredentialMutation && subject.User != user && (resolvedUser == "" || subject.User != string(resolvedUser)) {
		return fail()
	}
	if admission.Profile.Class == risk.Privileged {
		resource, err := privilegedCounterResource(s)
		if err != nil || subject.Actor != string(s.Binding.ActorID) || subject.Resource != resource {
			return fail()
		}
	}
	boundID := capabilityID
	if resolvedUser != "" && anonymousMFASendCounter(s) {
		boundID = s.Binding.AnonymousFlowID
	}
	if passkeySignup {
		boundID = s.Binding.AnonymousFlowID
	}
	native, e := prepareNativeCounter(r.counterPolicy, scope, subject, boundID, primaryTime)
	if e != nil {
		return fail()
	}
	b := native.Bindings()
	if b.PolicyVersion != r.policy {
		return fail()
	}
	versions := make([]byte, 4*len(b.Targets[0].Keys))
	for i, k := range b.Targets[0].Keys {
		binary.BigEndian.PutUint32(versions[i*4:], k.Version)
	}
	s.Fields = append(s.Fields, textField("counter.network", subject.Network), textField("counter.session", subject.Session), identity.FeatureField{Name: "counter.prepared-at", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: primaryTime}}, identity.FeatureField{Name: "counter.key-versions", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: versions}})
	if passkeySignup {
		s.Fields = append(s.Fields, textField("counter.device", subject.Device))
	}
	if capabilityID != "" {
		s.Fields = append(s.Fields, textField("counter.capability", capabilityID))
	}
	if resolvedUser != "" {
		s.Fields = append(s.Fields, textField("counter.subject", string(resolvedUser)))
	}
	var mapped identity.Command
	if resolvedUser != "" && (anonymousMFASendCounter(s) || s.Operation.OperationID == "identity.mfa.trusted-device-use") {
		cookie, _ := c.PreAuthCookie()
		mapped, e = identity.NewFeaturePreAuthCommand(s, cookie)
	} else if resolvedUser != "" {
		code, _ := c.OneTimeCode()
		cookie, _ := c.PreAuthCookie()
		mapped, e = identity.NewFeatureOneTimeCodePreAuthCommand(s, code, cookie)
		if s.Operation.OperationID == "identity.mfa.recovery-use" {
			recovery, _ := c.RecoveryCode()
			mapped, e = identity.NewFeatureRecoveryCodePreAuthCommand(s, recovery, cookie)
		}
	} else if password, proof, cookie, input := c.RequiredPasswordChangeInputCustody(); input {
		mapped, e = identity.NewFeatureRequiredPasswordChangeInputCommand(s, password, proof, cookie)
	} else if hash, proof, cookie, generated := c.RequiredPasswordChangeCustody(); generated {
		mapped, e = identity.NewFeatureRequiredPasswordChangeCommand(s, hash, proof, cookie)
	} else if hash, cookie, proof, firstSet := c.OAuthFirstPasswordCustody(); firstSet {
		// Keep the dedicated OAuth first-password verifier, original cookie and
		// proof together without selecting OTP or callback reauthentication.
		mapped, e = identity.NewFeatureOAuthFirstPasswordCommand(s, hash, cookie, proof)
	} else if hash, code, bearer, firstSet := c.PasswordFirstSetCustody(); firstSet {
		// First-password custody is disjoint from password change and generic
		// features; keep the original typed verifier, OTP and bearer together.
		mapped, e = identity.NewFeaturePasswordFirstSetCommand(s, hash, code, bearer)
	} else if hash, admin := c.AdminPasswordSetHash(); admin {
		mapped, e = identity.NewFeatureAdminPasswordSetCommand(s, hash)
	} else if hash, bearer, proof, authenticated := c.PasswordChangeCustody(); authenticated {
		// Rebuild the disjoint variant without dropping or renewing any original
		// custody. Counter preparation itself authenticates neither the bearer
		// nor the proof; the protected native feature remains their authority.
		mapped, e = identity.NewFeaturePasswordChangeCommand(s, hash, bearer, proof)
	} else if callback, present := c.OAuthReauthenticationInput(); present {
		bearer, bearerOK := c.SessionToken()
		proof, proofOK := c.OAuthReauthenticationCapabilityProof()
		if !bearerOK || !proofOK {
			return fail()
		}
		mapped, e = identity.NewFeatureOAuthReauthenticationCommand(s, callback, bearer, proof)
	} else if bearer, has := c.SessionToken(); has {
		// Authenticated feature counters retain the original borrowed bearer.
		// A scalar-only rebuild would strip the owning workflow's possession
		// custody before its protected primary admission can run.
		mapped, e = identity.NewFeatureSessionCommand(s, bearer)
	} else {
		mapped, e = identity.NewFeatureCommand(s)
	}
	if e != nil {
		return fail()
	}
	plan, e := counterPlan(b)
	if e != nil {
		return fail()
	}
	return mapped, plan, nil
}

// Select exact compound credential custody before considering generic feature
// metadata; a caller must not restore a selected action from fewer originals.
func counterCommandFeature(c identity.Command) (identity.FeatureCommandSpec, bool) {
	if s, ok := c.RequiredPasswordChangeInputFeature(); ok {
		return s, true
	}
	if s, ok := c.RequiredPasswordChangeFeature(); ok {
		return s, true
	}
	if s, ok := c.AdminPasswordSetFeature(); ok {
		return s, true
	}
	if s, ok := c.OAuthFirstPasswordFeature(); ok {
		return s, true
	}
	if s, ok := c.PasswordFirstSetFeature(); ok {
		return s, true
	}
	if s, ok := c.OAuthReauthenticationFeature(); ok {
		return s, true
	}
	if s, ok := c.Feature(); ok {
		if s.Operation == identity.RequiredPasswordChangeOperation() {
			return identity.FeatureCommandSpec{}, false
		}
		start := identitypostgres.OAuthRPReauthenticationStartOperation()
		switch s.Operation.OperationID {
		case "identity.password.set", identity.AdminPasswordSetOperation().OperationID, identity.OAuthReauthenticationOperation().OperationID:
			return identity.FeatureCommandSpec{}, false
		case start.OperationID:
			_, bearer := c.SessionToken()
			if !bearer || s.Operation != start || s.Binding.ValidateFor(start) != nil || s.Binding.ActorKind != authorization.SubjectUser || s.Binding.ActorID != identity.ActorID(s.Binding.UserID) {
				return identity.FeatureCommandSpec{}, false
			}
		}
		return s, true
	}
	return c.PasswordChangeFeature()
}
func counterPlan(b risk.CounterBinding) (identitypostgres.CommandCounterPlan, error) {
	raw, e := hex.DecodeString(b.Fingerprint)
	if e != nil || len(raw) != 32 {
		return identitypostgres.CommandCounterPlan{}, risk.ErrInvalidCounterCommand
	}
	p := identitypostgres.CommandCounterPlan{PolicyVersion: b.PolicyVersion}
	copy(p.Fingerprint[:], raw)
	return p, nil
}

type restoredCounter struct {
	command      risk.CounterCommand
	policy       risk.CommandCounterPolicy
	current      risk.CounterBinding
	scope        risk.Context
	subject      risk.Subject
	capabilityID string
}

func prepareNativeCounter(p risk.CommandCounterPolicy, scope risk.Context, subject risk.Subject, capabilityID string, at time.Time) (risk.CounterCommand, error) {
	if capabilityID != "" {
		if scope.Operation == "identity.password.change" {
			return p.PrepareRequiredPasswordChange(scope, subject, capabilityID, at)
		}
		if nativePasskeySignupCounterAction(scope.Operation) {
			return p.PreparePasskeySignup(scope, subject, capabilityID, at)
		}
		if scope.Operation == "identity.email.change-confirm" {
			return p.PrepareEmailChange(scope, subject, capabilityID, at)
		}
		if scope.Operation == "identity.mfa.otp-send" {
			return p.PrepareMFALoginSend(scope, subject, capabilityID, at)
		}
		if nativeMFACounterAction(scope.Operation) {
			return p.PrepareMFACompletion(scope, subject, capabilityID, at)
		}
		return p.PrepareVerification(scope, subject, capabilityID, at)
	}
	return p.Prepare(scope, subject, at)
}

func (n restoredCounter) validateAt(at time.Time) error {
	if n.capabilityID != "" {
		if n.scope.Operation == "identity.password.change" {
			return n.policy.ValidateRequiredPasswordChange(n.command, n.scope, n.subject, n.capabilityID, at)
		}
		if nativePasskeySignupCounterAction(n.scope.Operation) {
			return n.policy.ValidatePasskeySignup(n.command, n.scope, n.subject, n.capabilityID, at)
		}
		if n.scope.Operation == "identity.email.change-confirm" {
			return n.policy.ValidateEmailChange(n.command, n.scope, n.subject, n.capabilityID, at)
		}
		if n.scope.Operation == "identity.mfa.otp-send" {
			return n.policy.ValidateMFALoginSend(n.command, n.scope, n.subject, n.capabilityID, at)
		}
		if nativeMFACounterAction(n.scope.Operation) {
			return n.policy.ValidateMFACompletion(n.command, n.scope, n.subject, n.capabilityID, at)
		}
		return n.policy.ValidateVerification(n.command, n.scope, n.subject, n.capabilityID, at)
	}
	return n.policy.Validate(n.command, n.scope, n.subject, at)
}

func nativeMFACounterAction(action risk.Action) bool {
	return action == "identity.mfa.totp-verify" || action == "identity.mfa.otp-verify" || action == "identity.mfa.recovery-use" || action == "identity.mfa.trusted-device-use"
}

// ValidateCommandCounters reconstructs exact native scope and its original
// retained-key projection without IO. Historical key subsets remain decodable
// during rotation, but only current complete history admits a new charge.
func (r *Repository) ValidateCommandCounters(c identity.Command, p identitypostgres.CommandCounterPlan) error {
	_, e := r.restoreCounter(c, p)
	return e
}
func (r *Repository) restoreCounter(c identity.Command, p identitypostgres.CommandCounterPlan) (restoredCounter, error) {
	fail := func() (restoredCounter, error) { return restoredCounter{}, risk.ErrInvalidCounterCommand }
	if spec, _, ok := c.AccountUnlinkPreparationInput(); ok {
		return r.restoreAccountUnlinkCounter(spec.Binding, spec.SessionID, spec.Counters, p)
	}
	if spec, original, ok := c.AccountUnlinkCounterCommand(); ok {
		return r.restoreAccountUnlinkCounter(spec.Binding, spec.SessionID, original, p)
	}
	if _, _, _, ok := c.AccountLinkPreparationInput(); ok {
		return r.restoreAccountLinkPreparationCounter(c, p)
	}
	if _, _, ok := c.AccountLinkCounterCommand(); ok {
		return r.restoreAccountLinkCounter(c, p)
	}
	s, ok := counterCommandFeature(c)
	if !ok || r == nil || r.counters == nil || p.PolicyVersion != r.policy {
		return fail()
	}
	if anonymousMFASendCounter(s) || s.Operation.OperationID == "identity.mfa.trusted-device-use" {
		_, cookie := c.PreAuthCookie()
		_, code := c.OneTimeCode()
		_, recovery := c.RecoveryCode()
		if !cookie || code || recovery {
			return fail()
		}
	}
	scope := risk.Context{Tenant: string(s.Binding.TenantID), Operation: risk.Action(s.Binding.OperationID), Attempt: string(s.Binding.CommandID)}
	a, e := r.counters.Policy.Admit(scope.Operation)
	if e != nil {
		return fail()
	}
	subject := risk.Subject{}
	switch a.Profile.Class {
	case risk.CredentialMutation:
		subject.User = string(s.Binding.UserID)
		if s.Operation.OperationID == "identity.anonymous.upgrade" {
			if !anonymousUpgradeCounter(s) {
				return fail()
			}
			subject.User = s.Binding.RecordID
		}
	case risk.Privileged:
		subject.Actor = string(s.Binding.ActorID)
		subject.Resource, e = privilegedCounterResource(s)
		if e != nil {
			return fail()
		}
	default:
		return fail()
	}
	var at time.Time
	var versions []byte
	var capabilityID string
	count := 0
	for _, f := range s.Fields {
		if !strings.HasPrefix(f.Name, "counter.") {
			continue
		}
		count++
		switch f.Name {
		case "counter.network":
			if f.Value.Kind != identity.FeatureText {
				return fail()
			}
			subject.Network = f.Value.Text
		case "counter.session":
			if f.Value.Kind != identity.FeatureText {
				return fail()
			}
			subject.Session = f.Value.Text
		case "counter.device":
			if !anonymousPasskeySignupCounter(s) || f.Value.Kind != identity.FeatureText {
				return fail()
			}
			subject.Device = f.Value.Text
		case "counter.capability":
			if f.Value.Kind != identity.FeatureText || f.Value.Text == "" || s.Operation.Owner != "identity/email" && !anonymousMFACounter(s) && s.Operation != identity.RequiredPasswordChangeOperation() {
				return fail()
			}
			capabilityID = f.Value.Text
		case "counter.subject":
			if !anonymousMFACounter(s) && !anonymousMFASendCounter(s) || f.Value.Kind != identity.FeatureText || f.Value.Text == "" {
				return fail()
			}
			subject.User = f.Value.Text
		case "counter.prepared-at":
			if f.Value.Kind != identity.FeatureTime {
				return fail()
			}
			at = f.Value.Time
		case "counter.key-versions":
			if f.Value.Kind != identity.FeatureBytes || len(f.Value.Bytes) < 4 || len(f.Value.Bytes) > 16 || len(f.Value.Bytes)%4 != 0 {
				return fail()
			}
			versions = f.Value.Bytes
		default:
			return fail()
		}
	}
	expectedCount := 4
	if s.Operation == identity.RequiredPasswordChangeOperation() && capabilityID == "" || capabilityID != "" && s.Operation.OperationID == "identity.password.change" && s.Operation != identity.RequiredPasswordChangeOperation() {
		return fail()
	}
	if capabilityID != "" {
		expectedCount = 5
	}
	if anonymousMFACounter(s) {
		if capabilityID == "" || subject.User == "" {
			return fail()
		}
		expectedCount = 6
	}
	if anonymousMFASendCounter(s) {
		if capabilityID != "" || subject.User == "" {
			return fail()
		}
		expectedCount = 5
		capabilityID = s.Binding.AnonymousFlowID
	}
	if anonymousPasskeySignupCounter(s) {
		if capabilityID != "" || subject.User != "" || subject.Session != "" || subject.Device == "" {
			return fail()
		}
		expectedCount = 5
		capabilityID = s.Binding.AnonymousFlowID
	}
	if count != expectedCount {
		return fail()
	}
	aliases := make([]uint32, 0, len(versions)/4)
	for off := 0; off < len(versions); off += 4 {
		aliases = append(aliases, binary.BigEndian.Uint32(versions[off:]))
	}
	return r.restorePreparedCounter(scope, subject, capabilityID, at, aliases, p)
}

// Both canonical kernel commands and native feature commands use the same
// retained-key reconstruction. A current key set cannot renew original time,
// invent an old alias, or replace the original command's counter fingerprint.
func (r *Repository) restorePreparedCounter(scope risk.Context, subject risk.Subject, capabilityID string, at time.Time, versions []uint32, p identitypostgres.CommandCounterPlan) (restoredCounter, error) {
	fail := func() (restoredCounter, error) { return restoredCounter{}, risk.ErrInvalidCounterCommand }
	if r == nil || r.counters == nil || p.PolicyVersion != r.policy || len(versions) < 1 || len(versions) > 4 {
		return fail()
	}
	current, e := prepareNativeCounter(r.counterPolicy, scope, subject, capabilityID, at)
	if e != nil {
		return fail()
	}
	b := current.Bindings()
	var selected []risk.CounterDigestKey
	for index, version := range versions {
		if version == 0 || index > 0 && versions[index-1] <= version {
			return fail()
		}
		found := false
		for i, k := range b.Targets[0].Keys {
			if k.Version == version {
				selected = append(selected, r.counters.Keys[i])
				found = true
				break
			}
		}
		if !found {
			return fail()
		}
	}
	cfg := risk.CommandCounterPolicyConfig{Policy: r.counters.Policy, Keys: selected}
	policy, e := risk.NewCommandCounterPolicy(cfg)
	if e != nil {
		return fail()
	}
	original, e := prepareNativeCounter(policy, scope, subject, capabilityID, at)
	if e != nil {
		return fail()
	}
	expected, e := counterPlan(original.Bindings())
	if e != nil || expected != p {
		return fail()
	}
	return restoredCounter{command: original, policy: policy, current: b, scope: scope, subject: subject, capabilityID: capabilityID}, nil
}
