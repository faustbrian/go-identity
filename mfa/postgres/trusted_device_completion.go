package mfapostgres

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// TrustedDeviceCompletionConfig selects a native password-continuation device
// profile. Keys are independent device HMAC keys, indexed by their actual
// versions. The current key signs successors; retained keys only find originals.
// Policy must be explicitly selected. This owner has no pool or transaction.
type TrustedDeviceCompletionConfig struct {
	Deployment, SessionSchema string
	Policy                    mfa.TrustedDevicePolicy
	LookupKeys                map[uint32]session.TrustedDeviceLookupKey
	CurrentKeyVersion         uint32
	MaximumDuration           time.Duration
}

// TrustedDeviceCompletion borrows only the exact registered MFA owner's Work.
// It authenticates a device and completes the existing continuation, never a
// fresh factor. The session owner remains responsible for real password/browser
// authority, current admission policy and the sole replacement session.
type TrustedDeviceCompletion struct{ config TrustedDeviceCompletionConfig }

// NewTrustedDeviceCompletion freezes explicit startup configuration without IO.
// Install device-use and session issuance-purpose migrations before selection.
func NewTrustedDeviceCompletion(c TrustedDeviceCompletionConfig) (*TrustedDeviceCompletion, error) {
	if !trustedDeviceScopeID(c.Deployment) || !trustedDeviceSessionSchema(c.SessionSchema) || c.Policy == (mfa.TrustedDevicePolicy{}) || len(c.LookupKeys) == 0 || len(c.LookupKeys) > 16 || c.CurrentKeyVersion == 0 || c.LookupKeys[c.CurrentKeyVersion] == (session.TrustedDeviceLookupKey{}) || c.MaximumDuration <= 0 || c.MaximumDuration > 5*time.Second {
		return nil, invalidAuthority()
	}
	keys := make(map[uint32]session.TrustedDeviceLookupKey, len(c.LookupKeys))
	for version, key := range c.LookupKeys {
		if version == 0 || key == (session.TrustedDeviceLookupKey{}) {
			return nil, invalidAuthority()
		}
		keys[version] = key
	}
	c.LookupKeys = keys
	c.Deployment, c.SessionSchema = strings.Clone(c.Deployment), strings.Clone(c.SessionSchema)
	return &TrustedDeviceCompletion{config: c}, nil
}

// TrustedDeviceCompletionInput borrows original credential and per-command
// owned risk custody. Successor material is prepared once before fingerprinting,
// but may be persisted/released only if the authoritative original is due.
// Device is a snapshot, not authority; all fields are checked in live Work.
type TrustedDeviceCompletionInput struct {
	Device           mfa.TrustedDevice
	LookupKeyVersion uint32
	Token            session.Token
	Risk             risk.ProtectedProviderAdmission
	SuccessorID      mfa.TrustedDeviceID
	SuccessorToken   session.Token
	restored         *restoredTrustedDeviceSuccessor
}

type restoredTrustedDeviceSuccessor struct {
	command identity.Command
	version uint32
	sum     [32]byte
}

// Fields freezes credential comparisons, risk identity and prospective
// successor without retaining a bearer in the command. Risk must belong to this
// exact command attempt and tenant and must not claim an independent factor.
// This structural preparation does not admit a device or consume anything.
func (e *TrustedDeviceCompletion) Fields(binding identity.CommandBinding, input TrustedDeviceCompletionInput) ([]identity.FeatureField, error) {
	if e == nil || binding.OperationID != "identity.mfa.trusted-device-use" || binding.UserID != "" || binding.AnonymousFlowID == "" {
		return nil, invalidAuthority()
	}
	if _, err := mfa.NewTrustedDevice(input.Device.ID, input.Device.SubjectID, input.Device.ExpiresAt, input.Device.Version); err != nil {
		return nil, invalidAuthority()
	}
	if _, err := identity.ParseCommandID(string(input.SuccessorID)); err != nil || input.SuccessorID == input.Device.ID {
		return nil, invalidAuthority()
	}
	prepared := input.Risk.Prepared()
	if prepared.Scope.Tenant != string(binding.TenantID) || prepared.Scope.Operation != risk.Action(binding.OperationID) || prepared.Scope.Attempt != string(binding.CommandID) || prepared.Scope.IndependentFactor || prepared.Signature == ([32]byte{}) {
		return nil, identity.ForbiddenError{}
	}
	scope := session.TrustedDeviceLookupScope{Deployment: e.config.Deployment, TenantID: binding.TenantID, UserID: identity.UserID(input.Device.SubjectID)}
	old, err := input.Token.DigestForTrustedDevice(e.config.LookupKeys[input.LookupKeyVersion], scope)
	oldVersion, oldSum := old.Bindings()
	if err != nil || oldVersion != input.LookupKeyVersion {
		return nil, identity.ForbiddenError{}
	}
	var nextVersion uint32
	var nextSum [32]byte
	if input.restored != nil {
		nextVersion, nextSum = input.restored.version, input.restored.sum
		if input.SuccessorToken != (session.Token{}) || e.config.LookupKeys[nextVersion] == (session.TrustedDeviceLookupKey{}) || nextSum == ([32]byte{}) || nextVersion == oldVersion && nextSum == oldSum {
			return nil, identity.ForbiddenError{}
		}
	} else {
		_, next, err := e.lookups(input, scope)
		if err != nil {
			return nil, err
		}
		nextVersion, nextSum = next.Bindings()
	}
	return []identity.FeatureField{
		{Name: "device.id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(input.Device.ID)}},
		{Name: "device.version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: input.Device.Version}},
		{Name: "device.lookup-key", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(oldVersion)}},
		{Name: "device.lookup", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: oldSum[:]}},
		{Name: "device.risk", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: prepared.Signature[:]}},
		{Name: "device.successor", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(input.SuccessorID)}},
		{Name: "device.successor-key", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(nextVersion)}},
		{Name: "device.successor-lookup", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: nextSum[:]}},
	}, nil
}

func (e *TrustedDeviceCompletion) lookups(input TrustedDeviceCompletionInput, scope session.TrustedDeviceLookupScope) (session.TrustedDeviceLookupDigest, session.TrustedDeviceLookupDigest, error) {
	deny := func() (session.TrustedDeviceLookupDigest, session.TrustedDeviceLookupDigest, error) {
		return session.TrustedDeviceLookupDigest{}, session.TrustedDeviceLookupDigest{}, identity.ForbiddenError{}
	}
	old, err := input.Token.DigestForTrustedDevice(e.config.LookupKeys[input.LookupKeyVersion], scope)
	oldVersion, oldSum := old.Bindings()
	if err != nil || oldVersion != input.LookupKeyVersion {
		return deny()
	}
	// Key rotation changes HMAC output even for the same bearer. Compare both
	// tokens under the original key so a new key cannot disguise token reuse.
	comparison, err := input.SuccessorToken.DigestForTrustedDevice(e.config.LookupKeys[input.LookupKeyVersion], scope)
	_, comparisonSum := comparison.Bindings()
	if err != nil || subtle.ConstantTimeCompare(oldSum[:], comparisonSum[:]) == 1 {
		return deny()
	}
	next, err := input.SuccessorToken.DigestForTrustedDevice(e.config.LookupKeys[e.config.CurrentKeyVersion], scope)
	version, _ := next.Bindings()
	if err != nil || version != e.config.CurrentKeyVersion {
		return deny()
	}
	return old, next, nil
}

// RestoreInput reconstructs only digest custody from the exact native command
// restored from authenticated coordinator output. It does not authenticate that
// output, authorize Work or create a credential. The native preparation owner
// must first validate its original envelope, generation and complete command.
// The original submitted device token and current risk are checked again by
// Fields/Lock. Restored due rotation uses the original successor projection,
// including its retained key, and has no token to reveal on resume or replay.
func (e *TrustedDeviceCompletion) RestoreInput(command identity.Command, device mfa.TrustedDevice, lookupKeyVersion uint32, token session.Token, admission risk.ProtectedProviderAdmission) (TrustedDeviceCompletionInput, error) {
	deny := func() (TrustedDeviceCompletionInput, error) {
		return TrustedDeviceCompletionInput{}, identity.ForbiddenError{}
	}
	if e == nil {
		return deny()
	}
	p, ok := command.Feature()
	_, cookie := command.PreAuthCookie()
	_, code := command.OneTimeCode()
	_, recovery := command.RecoveryCode()
	if !ok || !cookie || code || recovery || p.Operation != (identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.trusted-device-use", SchemaID: "mfa-trusted-device-use", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}) {
		return deny()
	}
	input := TrustedDeviceCompletionInput{Device: device, LookupKeyVersion: lookupKeyVersion, Token: token, Risk: admission}
	retained := &restoredTrustedDeviceSuccessor{command: command}
	for _, field := range p.Fields {
		switch field.Name {
		case "device.successor":
			if field.Value.Kind != identity.FeatureText {
				return deny()
			}
			input.SuccessorID = mfa.TrustedDeviceID(field.Value.Text)
		case "device.successor-key":
			if field.Value.Kind != identity.FeatureUint64 || field.Value.Uint64 == 0 || field.Value.Uint64 > math.MaxUint32 {
				return deny()
			}
			retained.version = uint32(field.Value.Uint64)
		case "device.successor-lookup":
			if field.Value.Kind != identity.FeatureBytes || len(field.Value.Bytes) != 32 {
				return deny()
			}
			copy(retained.sum[:], field.Value.Bytes)
		}
	}
	input.restored = retained
	expected, err := e.Fields(p.Binding, input)
	if err != nil || !trustedDeviceCompletionFieldsMatch(p.Fields, expected) {
		return deny()
	}
	return input, nil
}

type trustedDeviceCompletionRow struct {
	version, enrollment, factorVersion           string
	factor, family, familyVersion, originPurpose string
	primary                                      string
	origin                                       []byte
	authority                                    []byte
	issued, expires                              time.Time
}

// LockedTrustedDeviceCompletion is serial, same-Work custody, not a proof.
// Zero, foreign, returned, finalized and already-recorded handles deny mutation.
type LockedTrustedDeviceCompletion struct {
	custody func() *lockedTrustedDeviceCompletion
}

type lockedTrustedDeviceCompletion struct {
	engine       *TrustedDeviceCompletion
	work         kernel.Work
	owner        kernel.MFACompletionContributor
	command      identity.Command
	binding      kernel.CapabilityReservationBinding
	plan         kernel.MFACompletionPlan
	input        TrustedDeviceCompletionInput
	continuation mfa.PartialAuthContinuation
	record       session.Session
	row          trustedDeviceCompletionRow
	recorded     bool
}

// Lock authenticates original credential possession, exact device/factor scope
// and active source family after the caller fences real primary authority.
// It reuses the native continuation serialization and preserves shared attempts.
// Provider IO must have finished before entry; risk is checked at database time.
// Every error must abort the coordinator's sole transaction.
func (e *TrustedDeviceCompletion) Lock(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command, input TrustedDeviceCompletionInput, record session.Session) (LockedTrustedDeviceCompletion, error) {
	deny := func() (LockedTrustedDeviceCompletion, error) {
		return LockedTrustedDeviceCompletion{}, identity.ForbiddenError{}
	}
	if ctx == nil || e == nil {
		return deny()
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return LockedTrustedDeviceCompletion{}, err
	}
	if input.restored != nil && input.restored.command != command {
		return deny()
	}
	_, code := command.OneTimeCode()
	_, recovery := command.RecoveryCode()
	if code || recovery {
		return deny()
	}
	b, plan, err := w.MFACompletionConsumption(owner)
	if err != nil || b.Command.OperationID != "identity.mfa.trusted-device-use" || identity.UserID(input.Device.SubjectID) != plan.UserID {
		return deny()
	}
	fields, err := e.Fields(b.Command, input)
	p, ok := command.Feature()
	if err != nil || !ok || !trustedDeviceCompletionFieldsMatch(p.Fields, fields) {
		return deny()
	}
	bounded, stop := context.WithTimeout(ctx, e.config.MaximumDuration)
	defer stop()
	store := completionTOTPStore(w)
	// This profile remembers only a previously confirmed TOTP enrollment. It
	// requires that the original challenge still permits that factor; it does
	// not verify TOTP or record a new factor authentication.
	continuation, now, err := lockMFAAttemptContinuation(bounded, store, kernel.MFATOTPAttemptBinding{Command: b.Command, Plan: plan, Fingerprint: b.Fingerprint, Generation: b.Generation}, "totp")
	if err != nil {
		return LockedTrustedDeviceCompletion{}, err
	}
	scope, _ := continuation.Bindings()
	if scope.VerificationCommandID != "" || scope.PasskeyCommandID != "" || scope.OAuthCommandID != "" || input.Risk.CheckAt(bounded, now) != nil {
		return deny()
	}
	lookup, _ := input.Token.DigestForTrustedDevice(e.config.LookupKeys[input.LookupKeyVersion], session.TrustedDeviceLookupScope{Deployment: e.config.Deployment, TenantID: b.Command.TenantID, UserID: plan.UserID})
	key, sum := lookup.Bindings()
	var row trustedDeviceCompletionRow
	err = store.query(bounded, trustedDeviceCompletionLockSQL, []any{string(b.Command.TenantID), string(plan.UserID), string(input.Device.ID), e.config.Deployment, int64(key), sum[:], e.config.SessionSchema}, &row.version, &row.factor, &row.enrollment, &row.factorVersion, &row.origin, &row.originPurpose, &row.family, &row.familyVersion, &row.authority, &row.issued, &row.expires, &row.primary)
	if err != nil {
		return LockedTrustedDeviceCompletion{}, attemptStoreError(bounded, err)
	}
	state := &lockedTrustedDeviceCompletion{engine: e, work: w, owner: owner, command: command, binding: b, plan: plan, input: input, continuation: continuation, record: record, row: row}
	if err := state.validateRecord(now); err != nil {
		return deny()
	}
	if _, err = evaluateTrustedDeviceAt(e.config.Policy, now, row.issued, input.Device); err != nil {
		return deny()
	}
	var family, version, status string
	err = store.query(bounded, `SELECT user_id,version::text,state FROM `+pgx.Identifier{e.config.SessionSchema}.Sanitize()+`.families WHERE tenant_id=$1 AND family_id=$2 FOR SHARE`, []any{string(b.Command.TenantID), row.family}, &family, &version, &status)
	if err != nil {
		return LockedTrustedDeviceCompletion{}, attemptStoreError(bounded, err)
	}
	if family != string(plan.UserID) || version != row.familyVersion || status != "active" {
		return deny()
	}
	return LockedTrustedDeviceCompletion{custody: func() *lockedTrustedDeviceCompletion { return state }}, nil
}

func trustedDeviceCompletionFieldsMatch(actual, expected []identity.FeatureField) bool {
	count := 0
	for _, a := range actual {
		if !strings.HasPrefix(a.Name, "device.") {
			continue
		}
		count++
		found := false
		for _, e := range expected {
			if a.Name == e.Name {
				left, _ := json.Marshal(a)
				right, _ := json.Marshal(e)
				found = string(left) == string(right)
				break
			}
		}
		if !found {
			return false
		}
	}
	return count == len(expected)
}

func (s *lockedTrustedDeviceCompletion) validateRecord(now time.Time) error {
	c, err := s.continuation.Bindings()
	r, re := s.record.Bindings()
	d, de := s.record.TrustedDeviceAuthentication().Bindings()
	a, ae := r.Authority.Bindings()
	originalRemember, oe := c.RememberPolicy.Bindings()
	remember, me := r.Remember.Bindings()
	digest, _ := s.continuation.ScopeDigest()
	var stored session.AuthoritySnapshotSpec
	if err != nil || re != nil || de != nil || ae != nil || oe != nil || me != nil || json.Unmarshal(s.row.authority, &stored) != nil || len(s.row.origin) != 16 {
		return identity.ForbiddenError{}
	}
	factorKey, err := FactorAuthorityKey(c.TenantID, identity.UserID(c.SubjectID))
	if err != nil {
		return identity.ForbiddenError{}
	}
	primary := r.Authentication.Proof
	if r.Authentication.Kind != session.AuthenticationTrustedDevice || primary.Method != "password" || primary.Purpose != session.PasswordMFAPrimaryPurpose || string(primary.ID) != string(c.PrimaryProofID) || !primary.IssuedAt.Equal(c.IssuedAt) || !primary.ExpiresAt.Equal(c.PrimaryProofExpiresAt) {
		return identity.ForbiddenError{}
	}
	if r.TenantID != c.TenantID || identity.SubjectID(r.UserID) != c.SubjectID || r.Audience != c.Audience || remember != originalRemember || d.Remember != remember || d.PrimaryCommandID != identity.CommandID(c.PrimaryProofID) {
		return identity.ForbiddenError{}
	}
	if d.CommandID != s.binding.Command.CommandID || d.ContinuationID != identity.CommandID(c.ID) || d.ContinuationVersion != c.Version || d.ContinuationScopeDigest != digest {
		return identity.ForbiddenError{}
	}
	if d.DeviceID != identity.CommandID(s.input.Device.ID) || d.DeviceVersion != s.input.Device.Version || d.DeviceOriginCommandID != identity.CommandID(base64.RawURLEncoding.EncodeToString(s.row.origin)) || s.row.version != strconv.FormatUint(d.DeviceVersion, 10) || !s.input.Device.ExpiresAt.Equal(s.row.expires) {
		return identity.ForbiddenError{}
	}
	if d.FactorID != s.row.factor || s.row.enrollment != strconv.FormatUint(d.EnrollmentVersion, 10) || s.row.factorVersion != strconv.FormatUint(c.FactorVersion, 10) || d.FactorAuthorityVersion != c.FactorVersion {
		return identity.ForbiddenError{}
	}
	expectedFactor := session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: factorKey, Version: c.FactorVersion}}
	if a.Factor != expectedFactor || a.Global != stored.Global || a.Tenant != stored.Tenant || a.User != stored.User || a.Credential != stored.Credential || a.Factor != stored.Factor || strconv.FormatUint(stored.SessionFamily.Version, 10) != s.row.familyVersion {
		return identity.ForbiddenError{}
	}
	if r.FamilyID == s.row.family || !r.IssuedAt.Equal(d.CheckedAt) || !trustedDeviceRecordLive(now, d.CheckedAt, d.ValidUntil) || !d.ValidUntil.Equal(minTrustedDeviceTime(c.ExpiresAt, s.row.expires)) {
		return identity.ForbiddenError{}
	}
	return nil
}

func minTrustedDeviceTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func (a LockedTrustedDeviceCompletion) live(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command, recorded bool) (*lockedTrustedDeviceCompletion, error) {
	if ctx == nil {
		return nil, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	if a.custody == nil {
		return nil, invalidAuthority()
	}
	s := a.custody()
	if s == nil || s.recorded != recorded || s.work != w || s.command != command || s.owner != owner {
		return nil, invalidAuthority()
	}
	if recorded {
		if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
			return nil, err
		}
	} else {
		if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
			return nil, err
		}
		b, plan, err := w.MFACompletionConsumption(owner)
		if err != nil || b != s.binding || plan != s.plan {
			return nil, invalidAuthority()
		}
	}
	return s, nil
}

// Scope returns the unchanged original continuation only during the exact
// protected callback. It is not proof of password comparison or a fresh factor.
func (a LockedTrustedDeviceCompletion) Scope(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command) (mfa.ContinuationSpec, error) {
	s, err := a.live(ctx, w, owner, command, false)
	if err != nil {
		return mfa.ContinuationSpec{}, err
	}
	return s.continuation.Bindings()
}

// IssuingPasswordPrimary lends only this authenticated device row's original
// password comparison command to the Password owner. That owner must verify
// its own immutable signed history and compare the actual credential ID/version;
// an account-wide credential epoch alone does not establish exact identity.
// It is usable in the exact original Apply and final commit check, not recovery.
func (a LockedTrustedDeviceCompletion) IssuingPasswordPrimary(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command) (identity.CommandID, error) {
	if a.custody == nil {
		return "", invalidAuthority()
	}
	s := a.custody()
	if s == nil {
		return "", invalidAuthority()
	}
	s, err := a.live(ctx, w, owner, command, s.recorded)
	if err != nil {
		return "", err
	}
	id, err := identity.ParseCommandID(s.row.primary)
	if err != nil {
		return "", identity.ForbiddenError{}
	}
	return id, nil
}

// Record completes the exact continuation only after the actual command-bound
// replacement session is persisted by its owner. At the selected age boundary,
// one locked transaction revokes the old digest and inserts one successor tied
// to that replacement. Young uses mint nothing. All effects remain provisional;
// only an exact known committed result may release original successor custody.
func RecordTrustedDeviceCompletion(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command, locked LockedTrustedDeviceCompletion) (TrustedDeviceIssueReceipt, error) {
	s, err := locked.live(ctx, w, owner, command, false)
	if err != nil {
		return TrustedDeviceIssueReceipt{}, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return TrustedDeviceIssueReceipt{}, err
	}
	if err := s.validateRecord(now); err != nil || s.input.Risk.CheckAt(ctx, now) != nil || requirePendingAt(s.continuation, now) != nil {
		return TrustedDeviceIssueReceipt{}, identity.ForbiddenError{}
	}
	if err := s.requireIssuedSession(ctx); err != nil {
		return TrustedDeviceIssueReceipt{}, err
	}
	receipt, err := completeTrustedDeviceUse(ctx, completionTOTPStore(w), s, now)
	if err != nil {
		return TrustedDeviceIssueReceipt{}, err
	}
	s.recorded = true
	return receipt, nil
}

// The protected entry has already authenticated primary/risk/device and actual
// session persistence. This private storage transition owns no commit/retry.
func completeTrustedDeviceUse(ctx context.Context, store totpAttemptSQL, s *lockedTrustedDeviceCompletion, now time.Time) (TrustedDeviceIssueReceipt, error) {
	c, _ := s.continuation.Bindings()
	if store.exec == nil || c.Version == math.MaxUint64 || c.AttemptsRemaining == 0 || requirePendingAt(s.continuation, now) != nil {
		return TrustedDeviceIssueReceipt{}, identity.ForbiddenError{}
	}
	timing, err := evaluateTrustedDeviceAt(s.engine.config.Policy, now, s.row.issued, s.input.Device)
	if err != nil {
		return TrustedDeviceIssueReceipt{}, err
	}
	// A device use is one completion attempt, not a fabricated TOTP success.
	// The unchanged shared budget advances exactly once with the terminal child.
	n, err := store.exec(ctx, trustedDeviceCompletionUpdateSQL, string(c.TenantID), string(c.ID), string(c.SubjectID), strconv.FormatUint(c.Version+1, 10), int32(c.AttemptsRemaining-1), s.plan.ScopeDigest[:], strconv.FormatUint(c.Version, 10), int16(c.State), int32(c.AttemptsRemaining))
	if err != nil || n != 1 {
		if err != nil {
			return TrustedDeviceIssueReceipt{}, attemptStoreError(ctx, err)
		}
		return TrustedDeviceIssueReceipt{}, identity.ForbiddenError{}
	}
	// Re-evaluate the authoritative age after any session uniqueness wait.
	if timing.RotationDue {
		return s.rotate(ctx, store, now)
	}
	return TrustedDeviceIssueReceipt{}, nil
}

func (s *lockedTrustedDeviceCompletion) requireIssuedSession(ctx context.Context) error {
	r, _ := s.record.Bindings()
	d, _ := s.record.TrustedDeviceAuthentication().Bindings()
	a, _ := r.Authority.Bindings()
	remember, _ := r.Remember.Bindings()
	lifetime, err := s.record.Lifetime(r.IssuedAt)
	if err != nil {
		return err
	}
	authentication, _ := json.Marshal(r.Authentication)
	device, _ := json.Marshal(d)
	authority, _ := json.Marshal(a)
	policy, _ := json.Marshal(remember)
	id, _ := base64.RawURLEncoding.DecodeString(string(s.binding.Command.CommandID))
	var found bool
	query := strings.ReplaceAll(trustedDeviceCompletionSessionSQL, "@schema@", pgx.Identifier{s.engine.config.SessionSchema}.Sanitize())
	err = completionTOTPStore(s.work).query(ctx, query, []any{string(r.TenantID), string(r.UserID), r.SessionID, r.FamilyID, int64(r.Lookup.KeyVersion), r.Lookup.Sum[:], lifetime.ExpiresAt.UTC().Format(trustedDeviceTimeLayout), string(authentication), string(device), string(authority), string(policy), r.IssuedAt.UTC().Format(time.RFC3339Nano), id}, &found)
	if err != nil {
		return attemptStoreError(ctx, err)
	}
	if !found {
		return identity.ForbiddenError{}
	}
	return nil
}

func (s *lockedTrustedDeviceCompletion) rotate(ctx context.Context, store totpAttemptSQL, now time.Time) (TrustedDeviceIssueReceipt, error) {
	r, _ := s.record.Bindings()
	c, _ := s.continuation.Bindings()
	d, _ := s.record.TrustedDeviceAuthentication().Bindings()
	if s.input.Device.Version == math.MaxUint64 || !trustedDeviceIssueTime(r.IssuedAt) {
		return TrustedDeviceIssueReceipt{}, identity.ForbiddenError{}
	}
	// Preserve the original absolute expiry; rotation must not silently renew
	// a remembered device's 30-day window (REFERENCE_PROFILE.md).
	device, err := mfa.NewTrustedDevice(s.input.SuccessorID, c.SubjectID, s.row.expires, 1)
	if err != nil {
		return TrustedDeviceIssueReceipt{}, err
	}
	if _, err := evaluateTrustedDeviceAt(s.engine.config.Policy, now, r.IssuedAt, device); err != nil {
		return TrustedDeviceIssueReceipt{}, err
	}
	n, err := store.exec(ctx, `UPDATE identity_mfa.trusted_devices SET state='revoked',version=version+1 WHERE tenant_id=$1 AND user_id=$2 AND device_id=$3 AND state='active' AND version=$4::numeric AND expires_at>clock_timestamp()`, string(c.TenantID), string(c.SubjectID), string(s.input.Device.ID), strconv.FormatUint(s.input.Device.Version, 10))
	if err != nil {
		return TrustedDeviceIssueReceipt{}, attemptStoreError(ctx, err)
	}
	if n != 1 {
		return TrustedDeviceIssueReceipt{}, identity.ForbiddenError{}
	}
	var key uint32
	var sum [32]byte
	if s.input.restored != nil {
		key, sum = s.input.restored.version, s.input.restored.sum
	} else {
		lookup, err := s.input.SuccessorToken.DigestForTrustedDevice(s.engine.config.LookupKeys[s.engine.config.CurrentKeyVersion], session.TrustedDeviceLookupScope{Deployment: s.engine.config.Deployment, TenantID: c.TenantID, UserID: r.UserID})
		if err != nil {
			return TrustedDeviceIssueReceipt{}, err
		}
		key, sum = lookup.Bindings()
	}
	a, _ := r.Authority.Bindings()
	authority, _ := json.Marshal(a)
	id, _ := base64.RawURLEncoding.DecodeString(string(s.binding.Command.CommandID))
	query := strings.ReplaceAll(trustedDeviceIssueInsertSQL, "'identity.mfa.totp-verify'", "'identity.mfa.trusted-device-use'")
	n, err = store.exec(ctx, query, string(c.TenantID), string(c.SubjectID), string(device.ID), s.engine.config.Deployment, int64(key), sum[:], r.IssuedAt.UTC(), device.ExpiresAt.UTC(), d.FactorID, strconv.FormatUint(d.EnrollmentVersion, 10), strconv.FormatUint(d.FactorAuthorityVersion, 10), id, string(c.PrimaryProofID), string(c.ID), d.ContinuationScopeDigest[:], strconv.FormatUint(c.Version, 10), s.engine.config.SessionSchema, r.SessionID, strconv.FormatUint(r.Version, 10), r.FamilyID, strconv.FormatUint(r.FamilyVersion, 10), int64(r.Lookup.KeyVersion), r.Lookup.Sum[:], string(authority))
	if err != nil {
		return TrustedDeviceIssueReceipt{}, attemptStoreError(ctx, err)
	}
	if n != 1 {
		return TrustedDeviceIssueReceipt{}, identity.ConflictError{}
	}
	if s.input.restored != nil {
		return TrustedDeviceIssueReceipt{}, nil
	}
	p, _ := s.command.Feature()
	return TrustedDeviceIssueReceipt{state: &trustedDeviceIssueReceipt{binding: s.binding.Command, operation: p.Operation, device: device, token: s.input.SuccessorToken}}, nil
}

// RequireRecordedTrustedDeviceCompletion confirms this original handle's
// provisional transition. No session or credential is recovered or reminted.
func RequireRecordedTrustedDeviceCompletion(ctx context.Context, w kernel.Work, owner kernel.MFACompletionContributor, command identity.Command, locked LockedTrustedDeviceCompletion) error {
	s, err := locked.live(ctx, w, owner, command, true)
	if err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if err := s.validateRecord(now); err != nil || s.input.Risk.CheckAt(ctx, now) != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

// The dependent origin lookup must remain an exact command point, rather than
// starting from every committed command in a small tenant and joining later.
// Outer UPDATE/SHARE clauses retain the device and underlying factor row locks.
const trustedDeviceCompletionLockSQL = `SELECT d.version::text,d.factor_id,d.enrollment_version::text,d.factor_authority_version::text,d.issuing_command_id,d.issuing_purpose,d.family_id,d.family_version::text,d.session_authority,d.issued_at,d.expires_at,d.primary_command_id
FROM identity_mfa.trusted_devices d
CROSS JOIN LATERAL (
 SELECT factor.* FROM identity_mfa.totp_factors factor
 WHERE factor.tenant_id=d.tenant_id AND factor.factor_id=d.factor_id AND factor.user_id=d.user_id
 AND factor.state=2 AND factor.confirmed_at IS NOT NULL AND factor.enrollment_version=d.enrollment_version
 OFFSET 0
) t
JOIN identity_mfa.factor_authorities f ON f.tenant_id=d.tenant_id AND f.user_id=d.user_id
CROSS JOIN LATERAL (
 SELECT true FROM identity.commands origin
 WHERE origin.tenant_id=d.tenant_id AND origin.purpose=d.issuing_purpose AND origin.command_id=d.issuing_command_id AND origin.state='committed'
 OFFSET 0
) committed_origin
WHERE d.tenant_id=$1 AND d.user_id=$2 AND d.device_id=$3 AND d.deployment=$4 AND d.digest_version=$5 AND d.digest=$6 AND d.session_schema=$7
AND d.state='active' AND d.expires_at>clock_timestamp()
AND f.version=d.factor_authority_version AND f.active_factors BETWEEN 1 AND 64
FOR UPDATE OF d FOR SHARE OF t`

const trustedDeviceCompletionUpdateSQL = `UPDATE identity_mfa.continuations SET state=3,version=$4::numeric,attempts_remaining=$5
WHERE tenant_id=$1 AND continuation_id=$2 AND user_id=$3 AND scope_digest=$6 AND version=$7::numeric AND state=$8 AND attempts_remaining=$9 AND expires_at>clock_timestamp()`

const trustedDeviceCompletionSessionSQL = `SELECT true FROM @schema@.sessions s
JOIN @schema@.families f USING(tenant_id,family_id,user_id)
JOIN @schema@.session_issuances j ON j.tenant_id=s.tenant_id AND j.user_id=s.user_id AND j.session_id=s.session_id AND j.family_id=s.family_id
WHERE s.tenant_id=$1 AND s.user_id=$2 AND s.session_id=$3 AND s.family_id=$4 AND s.version=1 AND s.family_version=1 AND f.version=1
AND s.state='active' AND f.state='active' AND s.digest_version=$5 AND s.digest=$6 AND s.expires_at=$7
AND s.record->'Authentication'=$8::jsonb AND s.record->'TrustedDevice'=$9::jsonb AND NOT s.record ? 'MFA'
AND s.record->'Authority'=$10::jsonb AND s.record->'Remember'=$11::jsonb
AND s.record->>'IssuedAt'=$12 AND s.record->>'LastActivityAt'=$12
AND j.command_id=$13 AND j.purpose='identity.mfa.trusted-device-use' FOR SHARE OF s,f,j`

// Format and encoders prevent accidental export of runtime or bearer custody.
func (TrustedDeviceCompletionConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.TrustedDeviceCompletionConfig(redacted)"))
}
func (*TrustedDeviceCompletion) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.TrustedDeviceCompletion(redacted)"))
}
func (TrustedDeviceCompletionInput) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.TrustedDeviceCompletionInput(redacted)"))
}
func (LockedTrustedDeviceCompletion) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.LockedTrustedDeviceCompletion(redacted)"))
}
func (TrustedDeviceCompletionConfig) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }
func (TrustedDeviceCompletionConfig) MarshalText() ([]byte, error) { return nil, invalidAuthority() }
func (*TrustedDeviceCompletion) MarshalJSON() ([]byte, error)      { return nil, invalidAuthority() }
func (*TrustedDeviceCompletion) MarshalText() ([]byte, error)      { return nil, invalidAuthority() }
func (TrustedDeviceCompletionInput) MarshalJSON() ([]byte, error)  { return nil, invalidAuthority() }
func (TrustedDeviceCompletionInput) MarshalText() ([]byte, error)  { return nil, invalidAuthority() }
func (LockedTrustedDeviceCompletion) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }
func (LockedTrustedDeviceCompletion) MarshalText() ([]byte, error) { return nil, invalidAuthority() }
