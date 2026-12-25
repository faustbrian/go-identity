package postgres

import (
	"context"
	"crypto/hmac"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// FirstPasswordConfirmation retains the original native email step-up, not
// permission to create a password. The actual Password owner must authorize its
// action, fence factors/risk/CSRF, and create its absent verifier in the same Work
// as OTP consumption. Immutable copies are concurrent-safe and own no resources.
type FirstPasswordConfirmation struct {
	read func() *firstPasswordConfirmation
}

type firstPasswordConfirmation struct {
	store    *Contributor
	source   identity.FeatureCommandSpec
	issued   otp.ChallengeSpec
	original AttemptAuthority
}

func (c FirstPasswordConfirmation) state() *firstPasswordConfirmation {
	if c.read == nil {
		return nil
	}
	return c.read()
}

// RestoreConfirmation authenticates unchanged generated native Send metadata.
// Obtain it from the committed native command owner, never a request-selected
// continuation. This restores the original generation, identifier, action,
// source session/family and deadlines without IO, code or freshness renewal.
// Ciphertext authenticity alone does not establish that Send committed; actual
// execution must find and reserve that exact persisted challenge.
func (s *FirstPasswordIssuer) RestoreConfirmation(ctx context.Context, generated identity.FeatureCommandSpec) (FirstPasswordConfirmation, error) {
	bad := func() (FirstPasswordConfirmation, error) { return FirstPasswordConfirmation{}, ErrInvalidCommand }
	if ctx == nil || s == nil || s.sender == nil || s.sender.owner == nil || s.sender.owner.store == nil || s.sender.owner.store.firstPassword == nil {
		return bad()
	}
	if err := ctx.Err(); err != nil {
		return FirstPasswordConfirmation{}, err
	}
	owner := s.sender.owner.store
	custody, err := owner.codec.restoreIssuanceContext(ctx, generated)
	if err != nil || custody.recipient == nil {
		return bad()
	}
	issued, err := custody.challenge.Bindings()
	original, action, selected := firstPasswordAuthorization(issued.Continuation)
	if err != nil || !selected || generated.Operation != issuanceOperation(identity.FeatureSubjectUser) ||
		generated.Binding.RecordID == "" || action.PolicyVersion != owner.firstPassword.action.PolicyVersion || !firstPasswordRecipient(original, custody.recipient) {
		return bad()
	}
	if _, err := owner.firstPasswordAuthority(original, generated.Binding, custody.authority); err != nil {
		return bad()
	}
	p := &firstPasswordConfirmation{source: identity.FeatureCommandSpec{Binding: generated.Binding, Operation: generated.Operation}, issued: issued, original: custody.authority}
	store := *owner
	store.send, store.initiation, store.firstPasswordConfirmation = nil, nil, p
	p.store = &store
	return FirstPasswordConfirmation{read: func() *firstPasswordConfirmation { return p }}, nil
}

// FirstPasswordConfirmationRequest selects only a committed native Send and its
// original self-user source. Flow retains bearer custody; no code or password is
// accepted. Caller is trusted request authentication input, not a claimed Allow.
type FirstPasswordConfirmationRequest struct {
	TenantID      identity.TenantID
	UserID        identity.UserID
	Caller        authorization.DecisionContext
	Flow          otp.SendFlow
	SendCommandID identity.CommandID
}

func (FirstPasswordConfirmationRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.postgres.FirstPasswordConfirmationRequest(redacted)"))
}
func (FirstPasswordConfirmationRequest) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (FirstPasswordConfirmationRequest) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

// ResolveConfirmation borrows the issuer's existing source coordinator and
// request-key provenance. QueryPolicy must be configured on that coordinator.
// It authenticates the exact committed Send, original bearer/session, current
// primary/identifier/family and original deadlines, with an independent current
// first-password action decision. Only opaque immutable custody is returned;
// this neither compares OTP nor grants a reusable authorization. Password must
// repeat protected admission in its actual Work. No journal or grant is added.
func (s *FirstPasswordIssuer) ResolveConfirmation(parent context.Context, r FirstPasswordConfirmationRequest) (FirstPasswordConfirmation, error) {
	bad := func(err error) (FirstPasswordConfirmation, error) { return FirstPasswordConfirmation{}, err }
	if parent == nil || s == nil || s.sender == nil || s.sender.owner == nil || s.sender.owner.store == nil || s.sender.owner.store.firstPassword == nil || s.sender.coordinator == nil || s.sender.coordinatorConfig.QueryPolicy == nil {
		return bad(ErrInvalidCommand)
	}
	if r.TenantID == "" || r.UserID == "" || r.Caller.Request.Tenant != authorization.TenantID(r.TenantID) || r.Caller.Request.Subject.Kind != authorization.SubjectUser || r.Caller.Request.Subject.ID != authorization.SubjectID(r.UserID) {
		return bad(ErrInvalidCommand)
	}
	if _, err := identity.ParseCommandID(string(r.SendCommandID)); err != nil {
		return bad(ErrInvalidCommand)
	}
	kind, flowID, bearer, err := r.Flow.Bindings()
	if err != nil || kind != otp.FlowAuthorizationAuthenticatedSession {
		return bad(ErrInvalidCommand)
	}
	ctx, stop := context.WithTimeout(parent, s.sender.timeout)
	defer stop()
	if err := ctx.Err(); err != nil {
		return bad(err)
	}
	binding := identity.CommandBinding{TenantID: r.TenantID, UserID: r.UserID, ActorID: identity.ActorID(r.UserID), ActorKind: authorization.SubjectUser}
	query := checkQuery(binding, r.SendCommandID, "identity.otp.send", true)
	caller := r.Caller.Clone()
	caller.PolicyRevision = authorization.Revision(s.sender.coordinatorConfig.QueryPolicy.PolicyVersion)
	caller.Request.Action = "identity.otp.send"
	caller.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(r.UserID)}
	owner := s.sender.owner
	record, err := s.sender.coordinator.QueryPreparedFeature(ctx, query, caller, kernel.FeatureRegistration{Contributor: owner.Descriptor(), Operation: issuanceOperation(identity.FeatureSubjectUser)}, owner)
	if err != nil {
		return bad(err)
	}
	defer clear(record.InputCiphertext)
	defer clear(record.OutputCiphertext)
	input, err := owner.store.restoreSendInitiation(ctx, record.InputBinding, record.InputCiphertext, bearer)
	if err != nil {
		return bad(err)
	}
	if input.suppressed {
		return bad(identity.ForbiddenError{})
	}
	original, action, selected := firstPasswordAuthorization(input.request.continuation)
	source, err := original.Bindings()
	if !selected || err != nil || source.TenantID != r.TenantID || source.UserID != r.UserID || source.SessionID != flowID {
		return bad(identity.ForbiddenError{})
	}
	if err := owner.store.firstPassword.authorize(ctx, otp.SendRequest{TenantID: r.TenantID, UserID: r.UserID, Caller: r.Caller, Flow: r.Flow, Purpose: otp.PurposeStepUp, Channel: otp.ChannelEmail, TargetID: action.TargetID}); err != nil {
		return bad(err)
	}
	initiated, err := owner.mapInitiatedSend(ctx, input)
	if err != nil {
		return bad(err)
	}
	generated, _, err := owner.RestoreFeaturePreparation(ctx, initiated, record.OutputGeneration, record.OutputCiphertext)
	if err != nil {
		return bad(err)
	}
	custody, flow, err := owner.store.authenticateIssuance(ctx, generated)
	if err != nil {
		return bad(err)
	}
	spec, selected := generated.Feature()
	if !selected || custody.recipient == nil {
		return bad(ErrInvalidCommand)
	}
	// This borrows only the existing Send primary-read helper; the generic
	// Check operation and its closed source selection remain unchanged.
	reader := CheckService{sender: s.sender}
	if err := reader.requireCurrent(ctx, spec.Binding, custody.authority, flow); err != nil {
		return bad(err)
	}
	expected := *custody.recipient
	current, err := owner.store.initiation.kernel.ResolveRecipient(ctx, expected.Query)
	if err != nil {
		return bad(err)
	}
	if current.Suppressed || current.User.ID != expected.User.ID || current.Identifier != expected.Identifier || current.Verification != expected.Verification || current.UserAuthorityVersion != expected.UserAuthorityVersion || current.IdentifierAuthorityVersion != expected.IdentifierAuthorityVersion || current.CredentialAuthorityVersion != expected.CredentialAuthorityVersion {
		return bad(identity.ForbiddenError{})
	}
	if err := reader.requireCurrent(ctx, spec.Binding, custody.authority, flow); err != nil {
		return bad(err)
	}
	return s.RestoreConfirmation(ctx, spec)
}

// Contributor is the exact consuming OTP participant for native registration.
// It cannot issue, meter a generic Check, or manufacture a Password transition.
func (c FirstPasswordConfirmation) Contributor() kernel.OTPExecutionContributor {
	p := c.state()
	if p == nil {
		return nil
	}
	return p.store
}

// NewConfirmationRecoveryContributor selects the same native OTP owner without
// live source, verifier, code or bearer custody. Register it only for original
// kernel receipt/recovery, whose retained encrypted reservation authenticates
// exact original provenance even after expiry/revocation. It cannot prepare or
// admit a fresh consuming submission. No retry, release authority, journal or
// background resource is created; only the kernel may prove noncommit/release.
func (s *FirstPasswordIssuer) NewConfirmationRecoveryContributor() (*Contributor, error) {
	if s == nil || s.sender == nil || s.sender.owner == nil || s.sender.owner.store == nil || s.sender.owner.store.firstPassword == nil {
		return nil, ErrInvalidCommand
	}
	store := *s.sender.owner.store
	store.send, store.initiation = nil, nil
	store.firstPasswordConfirmation = &firstPasswordConfirmation{store: &store}
	return &store, nil
}

// OriginalAuthority projects the original existing-user epochs, not a current
// observation or permission. Keep these unchanged in the native password intent.
func (c FirstPasswordConfirmation) OriginalAuthority() (kernel.UserAuthorityAdmission, error) {
	p := c.state()
	if p == nil {
		return kernel.UserAuthorityAdmission{}, ErrInvalidCommand
	}
	a := p.original
	return kernel.UserAuthorityAdmission{UserAuthorityVersion: a.UserAuthorityVersion, IdentifierAuthorityVersion: a.IdentifierAuthorityVersion, CredentialAuthorityVersion: a.CredentialAuthorityVersion}, nil
}

// SourceFields returns an owned original-session projection for native intent
// binding. These sensitive fields grant no authority and must not be logged.
func (c FirstPasswordConfirmation) SourceFields() ([]identity.FeatureField, error) {
	p := c.state()
	if p == nil {
		return nil, ErrInvalidCommand
	}
	original, _, selected := firstPasswordAuthorization(p.issued.Continuation)
	if !selected {
		return nil, ErrInvalidCommand
	}
	return sessionpg.OriginalSessionFields(original)
}

// Timeline returns the exact original challenge interval, never renewed time.
func (c FirstPasswordConfirmation) Timeline() (time.Time, time.Time, error) {
	p := c.state()
	if p == nil || !nativeTime(p.issued.IssuedAt) || !nativeTime(p.issued.ExpiresAt) || !p.issued.ExpiresAt.After(p.issued.IssuedAt) {
		return time.Time{}, time.Time{}, ErrInvalidCommand
	}
	return p.issued.IssuedAt, p.issued.ExpiresAt, nil
}

func (p *firstPasswordConfirmation) matches(spec identity.FeatureCommandSpec) error {
	if p == nil || p.store == nil || spec.Operation != firstPasswordConfirmationOperation() || spec.Binding.ValidateFor(spec.Operation) != nil {
		return ErrInvalidCommand
	}
	b, source := spec.Binding, p.source.Binding
	_, action, selected := firstPasswordAuthorization(p.issued.Continuation)
	if !selected || b.CommandID == source.CommandID || b.TenantID != source.TenantID || b.UserID != source.UserID ||
		b.ActorID != source.ActorID || b.ActorKind != source.ActorKind || b.RecordID != action.TargetID ||
		b.PolicyID != action.PolicyID || b.PolicyVersion != action.PolicyVersion || b.LinkMode != source.LinkMode {
		return ErrInvalidCommand
	}
	return nil
}

// Prepare reads only this original challenge's version for one new logical
// submission. It does not compare the code, create a transaction or authorize
// Password. On ambiguity restore the original prepared command instead.
func (c FirstPasswordConfirmation) Prepare(ctx context.Context, pool *database.Pool, root identity.Command, keyVersion uint32) (identity.Command, kernel.OTPAttemptPlan, error) {
	p := c.state()
	if ctx == nil || p == nil || p.store == nil || pool == nil || pool.Raw() == nil {
		return identity.Command{}, kernel.OTPAttemptPlan{}, ErrInvalidCommand
	}
	ctx, stop := context.WithTimeout(ctx, p.store.codec.maximumDuration)
	defer stop()
	spec, selected := root.PasswordFirstSetFeature()
	_, _, bearer, custody := root.PasswordFirstSetCustody()
	if !selected || !custody {
		return identity.Command{}, kernel.OTPAttemptPlan{}, ErrInvalidCommand
	}
	if _, err := p.authenticate(ctx, spec, bearer); err != nil {
		return identity.Command{}, kernel.OTPAttemptPlan{}, err
	}
	scope, err := p.issued.Continuation.DigestScope()
	if err != nil {
		return identity.Command{}, kernel.OTPAttemptPlan{}, ErrInvalidCommand
	}
	digest, err := p.store.codec.verifier.ScopeDigest(scope, p.issued.Digest.KeyVersion)
	if err != nil {
		return identity.Command{}, kernel.OTPAttemptPlan{}, ErrInvalidCommand
	}
	var encoded string
	continuation, _ := p.issued.Continuation.Bindings()
	err = pool.Raw().QueryRow(ctx, `SELECT version::text FROM `+pgx.Identifier{p.store.schema}.Sanitize()+`.challenges WHERE tenant_id=$1 AND challenge_id=$2 AND digest_key_version=$3 AND scope_digest=$4`, string(p.source.Binding.TenantID), continuation.Scope.ChallengeID, int64(p.issued.Digest.KeyVersion), digest.Value[:]).Scan(&encoded)
	if err != nil {
		return identity.Command{}, kernel.OTPAttemptPlan{}, custodyFailure(ctx)
	}
	version, err := strconv.ParseUint(encoded, 10, 64)
	if err != nil || version == 0 || strconv.FormatUint(version, 10) != encoded {
		return identity.Command{}, kernel.OTPAttemptPlan{}, ErrUnavailable
	}
	return c.prepare(ctx, root, version, keyVersion)
}

func (c FirstPasswordConfirmation) prepare(ctx context.Context, root identity.Command, version uint64, keyVersion uint32) (identity.Command, kernel.OTPAttemptPlan, error) {
	bad := func() (identity.Command, kernel.OTPAttemptPlan, error) {
		return identity.Command{}, kernel.OTPAttemptPlan{}, ErrInvalidCommand
	}
	p := c.state()
	if ctx == nil || p == nil || p.store == nil || version == 0 {
		return bad()
	}
	spec, selected := root.PasswordFirstSetFeature()
	hash, code, bearer, custody := root.PasswordFirstSetCustody()
	if !selected || !custody || p.matches(spec) != nil {
		return bad()
	}
	if _, err := p.authenticate(ctx, spec, bearer); err != nil {
		return bad()
	}
	issuer, retained := p.store.codec.issuers[keyVersion]
	if !retained {
		return bad()
	}
	attempt, err := issuer.PrepareForCommand(ctx, spec.Binding, spec.Operation, p.issued.Continuation, otp.AttemptModeConsume, version, code)
	if err != nil {
		return identity.Command{}, kernel.OTPAttemptPlan{}, err
	}
	mapped, plan, err := p.store.codec.mapAttemptProfile(ctx, attempt, p.issued.Digest.KeyVersion, spec, &p.original, true)
	if err != nil {
		return identity.Command{}, kernel.OTPAttemptPlan{}, err
	}
	metadata, _ := mapped.Feature()
	command, err := identity.NewFeaturePasswordFirstSetCommand(metadata, hash, code, bearer)
	if err != nil || p.store.ValidateOTPAttemptCommand(command, plan) != nil {
		return bad()
	}
	return command, plan, ctx.Err()
}

// RestorePrepared restores exact server-owned attempt metadata without reading
// a newer challenge, allocating another attempt, or renewing source validity.
// The native caller must authenticate retained request-key provenance and keep
// the same prepared verifier/code/bearer custody; no raw secrets are persisted.
func (c FirstPasswordConfirmation) RestorePrepared(ctx context.Context, root identity.Command, retained identity.FeatureCommandSpec) (identity.Command, kernel.OTPAttemptPlan, error) {
	bad := func() (identity.Command, kernel.OTPAttemptPlan, error) {
		return identity.Command{}, kernel.OTPAttemptPlan{}, ErrInvalidCommand
	}
	p := c.state()
	if ctx == nil || p == nil || p.store == nil {
		return bad()
	}
	if err := ctx.Err(); err != nil {
		return identity.Command{}, kernel.OTPAttemptPlan{}, err
	}
	base, selected := root.PasswordFirstSetFeature()
	hash, code, bearer, custody := root.PasswordFirstSetCustody()
	static := retained
	static.Fields = slices.DeleteFunc(slices.Clone(retained.Fields), func(f identity.FeatureField) bool { return otpField(f.Name) })
	if len(base.Fields) == 0 {
		base.Fields = nil
	}
	if len(static.Fields) == 0 {
		static.Fields = nil
	}
	if !selected || !custody || !reflect.DeepEqual(base, static) || p.matches(base) != nil {
		return bad()
	}
	original, err := p.store.codec.restoreCustody(retained)
	if err != nil || original.authority == nil || *original.authority != p.original || !firstPasswordAttemptRecord(original.record) {
		return bad()
	}
	if !sameFirstPasswordContinuation(original.record.Attempt.Continuation, p.issued.Continuation) {
		return bad()
	}
	var version uint32
	for _, field := range retained.Fields {
		if field.Name == "otp.digest-key-version" {
			version = uint32(field.Value.Uint64)
		}
	}
	plan, err := p.store.codec.recordPlan(original.record, version)
	if err != nil || version != p.issued.Digest.KeyVersion {
		return bad()
	}
	command, err := identity.NewFeaturePasswordFirstSetCommand(retained, hash, code, bearer)
	if err != nil || p.store.ValidateOTPAttemptCommand(command, plan) != nil {
		return bad()
	}
	return command, plan, ctx.Err()
}

func sameFirstPasswordContinuation(a, b otp.Continuation) bool {
	x, e := encodeFirstPasswordContinuation(a)
	y, f := encodeFirstPasswordContinuation(b)
	defer clear(x)
	defer clear(y)
	return e == nil && f == nil && slices.Equal(x, y)
}

func (p *firstPasswordConfirmation) authenticate(ctx context.Context, spec identity.FeatureCommandSpec, bearer auth.BearerCredential) (nativeFlow, error) {
	if p.matches(spec) != nil {
		return nativeFlow{}, ErrInvalidCommand
	}
	original, action, _ := firstPasswordAuthorization(p.issued.Continuation)
	return p.store.authenticateFirstPasswordSpec(ctx, spec, original, action, p.original, bearer)
}

// Admit fences actual original primary, verified identifier and source session
// in this exact Password callback. Independent current action/factor/risk/CSRF
// checks remain mandatory native-owner work before any OTP comparison.
func (c FirstPasswordConfirmation) Admit(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command) error {
	p := c.state()
	if ctx == nil || p == nil || p.store == nil {
		return ErrInvalidCommand
	}
	b, f, _, err := w.FeatureScope(owner)
	spec, selected := command.PasswordFirstSetFeature()
	_, _, bearer, custody := command.PasswordFirstSetCustody()
	if err != nil || !selected || !custody || b != spec.Binding || f.Operation != firstPasswordConfirmationOperation() || f.Contributor != (kernel.ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}) {
		return ErrInvalidCommand
	}
	flow, err := p.authenticate(ctx, spec, bearer)
	if err != nil {
		return err
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, owner, p.original.Directory); err != nil {
		return err
	}
	if err := w.RequireActiveUserAuthorization(ctx, owner, p.original.UserAuthorization); err != nil {
		return err
	}
	if err := p.store.requireFirstPasswordIdentifier(ctx, w, owner, flow, b); err != nil {
		return err
	}
	if err := requireNativeFlow(ctx, w, p.store, flow, nil); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	return p.store.flowTime(flow, now)
}

// Check repeats original admission after native effects without inferring their
// success or extending any deadline. Kernel and Password own their final effects.
func (c FirstPasswordConfirmation) Check(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command) error {
	return c.Admit(ctx, w, owner, command)
}

func (FirstPasswordConfirmation) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.postgres.FirstPasswordConfirmation(redacted)"))
}
func (FirstPasswordConfirmation) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (FirstPasswordConfirmation) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

// Retained source state is authenticated against the original bearer only;
// current session/family and time remain transaction-local checks.
func (p *Contributor) authenticateFirstPasswordSpec(ctx context.Context, spec identity.FeatureCommandSpec, original session.Session, action otp.OTPFirstPasswordBinding, a AttemptAuthority, bearer auth.BearerCredential) (nativeFlow, error) {
	if ctx == nil || p == nil || p.firstPassword == nil || spec.Binding.PolicyID != action.PolicyID || spec.Binding.PolicyVersion != action.PolicyVersion || action.PolicyVersion != p.firstPassword.action.PolicyVersion {
		return nativeFlow{}, ErrInvalidCommand
	}
	if err := ctx.Err(); err != nil {
		return nativeFlow{}, err
	}
	if _, err := p.firstPasswordAuthority(original, spec.Binding, a); err != nil {
		return nativeFlow{}, err
	}
	s, err := original.Bindings()
	if err != nil {
		return nativeFlow{}, ErrInvalidCommand
	}
	key, retained := p.firstPassword.source.keys[s.Lookup.KeyVersion]
	token, err := session.ParseToken(bearer.Token())
	if !retained || err != nil {
		return nativeFlow{}, ErrInvalidCommand
	}
	actual, err := token.Digest(key, string(s.TenantID))
	if err != nil || actual.KeyVersion != s.Lookup.KeyVersion || !hmac.Equal(actual.Sum[:], s.Lookup.Sum[:]) {
		return nativeFlow{}, ErrInvalidCommand
	}
	if err := ctx.Err(); err != nil {
		return nativeFlow{}, err
	}
	return nativeFlow{session: original, firstPassword: action}, nil
}

func (p *Contributor) firstPasswordOriginalContext(ctx context.Context, command identity.Command, plan kernel.OTPAttemptPlan) (otp.AttemptCommand, AttemptAuthority, error) {
	bad := func() (otp.AttemptCommand, AttemptAuthority, error) {
		return otp.AttemptCommand{}, AttemptAuthority{}, countedRestoreFailure(ctx)
	}
	if ctx == nil {
		return otp.AttemptCommand{}, AttemptAuthority{}, ErrInvalidCommand
	}
	if p == nil || p.codec == nil || p.firstPasswordConfirmation == nil || plan.Mode != kernel.OTPConsume {
		return bad()
	}
	spec, selected := command.PasswordFirstSetFeature()
	_, _, bearer, custody := command.PasswordFirstSetCustody()
	if !selected || !custody || p.firstPasswordConfirmation.matches(spec) != nil {
		return bad()
	}
	original, err := p.codec.restoreCustodyContext(ctx, spec)
	if err != nil || original.authority == nil || *original.authority != p.firstPasswordConfirmation.original || !firstPasswordAttemptRecord(original.record) || !sameFirstPasswordContinuation(original.record.Attempt.Continuation, p.firstPasswordConfirmation.issued.Continuation) {
		return bad()
	}
	attempt, err := p.codec.restoreAttemptContext(ctx, command, plan)
	if err != nil {
		return bad()
	}
	bounded, stop := context.WithTimeout(ctx, p.codec.maximumDuration)
	defer stop()
	if _, err := p.firstPasswordConfirmation.authenticate(bounded, spec, bearer); err != nil {
		return bad()
	}
	return attempt, *original.authority, nil
}

func (p *Contributor) retainedFlowAuthority(flow nativeFlow, binding identity.CommandBinding, authority AttemptAuthority) error {
	if flow.firstPassword != (otp.OTPFirstPasswordBinding{}) {
		if p.firstPasswordConfirmation == nil {
			return ErrInvalidCommand
		}
		_, err := p.firstPasswordAuthority(flow.session, binding, authority)
		return err
	}
	return p.sessionAuthority(flow.session, binding, authority)
}
