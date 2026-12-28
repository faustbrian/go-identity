package postgres

import (
	"context"
	"fmt"
	database "github.com/faustbrian/go-postgres"
	"sync"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

// CapabilityIssuanceContributor owns capability.issuance v1 persistence and
// recovery, not the originating mutation or its transaction. Validation is
// bounded and pure. Persistence must match the staged authenticated Grants to
// their exact original envelope fingerprints and independently keyed replay
// digests before inserting absent issued state. It must retain original command,
// fingerprint and generation separately from subsequent consumption binding;
// mismatched or terminal records must never be replaced/reactivated. No bearer,
// signer, network operation, caller hook or private transaction belongs here.
// Methods support concurrent independent commands; phase handles are serial-use.
type CapabilityIssuanceContributor interface {
	RecoveryContributor
	ValidateCapabilityIssuance(identity.CommandBinding, CapabilityIssuancePlan) error
	PersistCapabilityIssuance(context.Context, CapabilityIssuanceWork) error
}

// CapabilityIssuanceBinding is original-command metadata, never a proof of
// authorization or committed outcome. PreviousGeneration is zero in persistence;
// recovery supplies the original previous generation and the new fenced owner.
// Plan is an owned copy. Neither generation changes the signed credential expiry.
type CapabilityIssuanceBinding struct {
	Command                        identity.CommandBinding
	Plan                           CapabilityIssuancePlan
	Fingerprint                    [32]byte
	Generation, PreviousGeneration uint64
}

// Format hides retained correlation and signed-envelope metadata.
func (CapabilityIssuanceBinding) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.CapabilityIssuanceBinding(redacted)"))
}

// MarshalJSON rejects serialization of retained issuance bindings.
func (CapabilityIssuanceBinding) MarshalJSON() ([]byte, error) { return nil, invalidWork() }

type workIssuance struct {
	plan       *CapabilityIssuancePlan
	grants     []capability.Grant
	staged     []bool
	invocation *capabilityIssuanceState
	persisted  bool
}

type capabilityIssuanceState struct {
	work   Work
	owner  CapabilityIssuanceContributor
	active bool
}

// CapabilityIssuanceWork is granted only during the exact enlisted owner's
// original-command persistence invocation. There is no constructor, general
// Work escape hatch or transaction closure. Aliases expire when the invocation
// returns, including panic. Close every row before return; existing Work bounds
// and earlier deadlines apply. A successful insert remains provisional.
type CapabilityIssuanceWork struct{ state *capabilityIssuanceState }

// Format hides invocation custody and transaction state.
func (CapabilityIssuanceWork) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.CapabilityIssuanceWork(redacted)"))
}

// MarshalJSON rejects serialization of phase authority.
func (CapabilityIssuanceWork) MarshalJSON() ([]byte, error) { return nil, invalidWork() }

func (w CapabilityIssuanceWork) usable() error {
	s := w.state
	if s == nil || !s.active || s.work.state == nil || s.work.state.issuance == nil || s.work.state.issuance.invocation != s || s.work.state.execution == nil || s.work.state.execution.reservation == nil {
		return invalidWork()
	}
	return s.work.usable()
}

// Binding supplies an owned snapshot only to the currently invoked exact owner.
func (w CapabilityIssuanceWork) Binding(p CapabilityIssuanceContributor) (CapabilityIssuanceBinding, error) {
	if w.usable() != nil || !sameParticipant(p, w.state.owner) {
		return CapabilityIssuanceBinding{}, invalidWork()
	}
	s := w.state.work.state
	return CapabilityIssuanceBinding{Command: s.binding, Plan: *cloneCapabilityIssuancePlan(s.issuance.plan), Fingerprint: s.execution.reservation.plan.fingerprint, Generation: s.generation}, nil
}

// Grants returns immutable authenticated authority only during the owner phase.
// Payload accessors remain defensive copies. These grants carry no bearer bytes
// and do not prove current authorization or committed issuance. The owner must
// verify the original-envelope/replay bindings; metadata equality alone is not
// sufficient. Returning the slice conveys no SQL or future invocation authority.
func (w CapabilityIssuanceWork) Grants(p CapabilityIssuanceContributor) ([]capability.Grant, error) {
	if _, err := w.Binding(p); err != nil {
		return nil, err
	}
	return append([]capability.Grant(nil), w.state.work.state.issuance.grants...), nil
}

// Exec executes bounded participant SQL, never transaction closure.
func (w CapabilityIssuanceWork) Exec(ctx context.Context, sql string, args ...any) (int64, error) {
	if err := w.usable(); err != nil {
		return 0, err
	}
	return w.state.work.Exec(ctx, sql, args...)
}

// Query returns invocation-owned bounded rows; close them before return.
func (w CapabilityIssuanceWork) Query(ctx context.Context, sql string, args ...any) (*WorkRows, error) {
	if err := w.usable(); err != nil {
		return nil, err
	}
	return w.state.work.Query(ctx, sql, args...)
}

// DatabaseTime reads primary UTC without extending the lease or credential.
func (w CapabilityIssuanceWork) DatabaseTime(ctx context.Context) (time.Time, error) {
	if err := w.usable(); err != nil {
		return time.Time{}, err
	}
	return w.state.work.DatabaseTime(ctx)
}

// StageCapabilityIssuanceFor stages one authenticated, subject-bound grant for
// the exact declared issuer, not a caller-authored proof projection. Index is
// the frozen plan position. Grant identity, purpose, tenant, subject, exclusive
// expiry and single-use maximum must match. The issuer remains responsible for
// cryptographic envelope/replay provenance and workflow policy.
// A declared RegistrationUserID instead selects only this Work's successfully
// created anonymous-signup user for identifier verification; it never changes
// the original command binding or permits arbitrary subject selection.
// ResetRecipientUserID instead requires this invocation's successful primary
// recipient/credential fence and matching original reset scope. Neither target
// alone proves current factor eligibility or complete workflow authorization.
// MagicLinkRecipientUserID likewise requires the exact magic-link invocation's
// primary verified-email fence and signed original identifier/security scope.
// MFAContinuationUserID selects only the closed challenge owner's subject after
// provisional primary consumption, with exact signed continuation scope/time.
// No bearer is exposed or stored here; encrypted delivery must be staged by
// its registered owner. Failure poisons this command. Foreign owners are denied
// before staging. Work and aliases must remain serial-use.
func (w Work) StageCapabilityIssuanceFor(p CapabilityIssuanceContributor, index uint16, grant capability.Grant) error {
	if err := w.usable(); err != nil {
		return err
	}
	d := w.state.issuance
	if w.state.magicLinkRequestAccepted {
		return w.fail(w.state.ctx, invalidWork())
	}
	if d == nil || d.invocation != nil || d.persisted || w.state.execution == nil || w.state.execution.reservation == nil {
		return invalidWork()
	}
	owned := false
	for _, e := range w.state.execution.reservation.plan.contributors {
		if e.descriptor == d.plan.Contributor {
			owned = sameParticipant(p, e.contributor)
			break
		}
	}
	if !owned {
		return invalidWork()
	}
	if int(index) >= len(d.plan.Grants) || d.staged[index] {
		return w.fail(w.state.ctx, invalidWork())
	}
	v, payload := d.plan.Grants[index], grant.Payload()
	subject := string(w.state.binding.UserID)
	// userSubject stays true unless the subject is a known non-user locator,
	// so a new subject path fails closed under the issuable-user check.
	userSubject := true
	if w.state.feature != nil && w.state.feature.Operation == CurrentAddressChangeConfirmationOperation() {
		selected, err := currentAddressChangeConfirmationIssuanceSubject(w.state, payload)
		if err != nil {
			return w.fail(w.state.ctx, err)
		}
		subject = string(selected)
	}
	if w.state.feature != nil && w.state.feature.Operation == CurrentAddressChangeRequestOperation() {
		selected, err := currentAddressChangeRequestSubject(w.state, w.state.execution.reservation.plan.snapshot(), payload)
		if err != nil {
			return w.fail(w.state.ctx, err)
		}
		subject = string(selected)
	}
	if privacyDownloadIssuanceSelected(w.state.feature) &&
		(!w.state.featureApplying || !matchesReadyPrivacyDownloadGrant(w.state.privacyDownloadArtifact, payload)) {
		return w.fail(w.state.ctx, identity.ForbiddenError{})
	}
	if w.state.binding.OperationID == ssoBreakGlassIssueID {
		if w.state.featureApplyCommand == nil {
			return w.fail(w.state.ctx, invalidWork())
		}
		intent, ok := decodeSSOBreakGlassIssue(*w.state.featureApplyCommand)
		if !ok || !validSSOBreakGlassIssueGrant(w.state.binding, intent, payload) {
			return w.fail(w.state.ctx, invalidWork())
		}
	}
	if w.state.binding.OperationID == ssoSAMLLogoutRelayIssuePurpose {
		if w.state.featureApplyCommand == nil {
			return w.fail(w.state.ctx, invalidWork())
		}
		intent, ok := decodeSSOSAMLLogoutRelayIssue(*w.state.featureApplyCommand)
		if !ok || !validSSOSAMLLogoutRelayIssueGrant(w.state.binding, intent, payload) {
			return w.fail(w.state.ctx, invalidWork())
		}
		// Logout must still reach a suspended or departing user's sessions;
		// the relay grants nothing but that logout.
		userSubject = false
	}
	if _, localRP := oauthRPOriginalOperation(w.state.binding.OperationID); localRP || enterpriseSigninStartOperationID(w.state.binding.OperationID) {
		var err error
		subject, err = oauthRPInitiationGrantSubject(w.state.binding, w.state.execution.reservation.plan.snapshot(), payload)
		if err != nil {
			return w.fail(w.state.ctx, err)
		}
		userSubject = false
	}
	if w.state.binding.OperationID == oneTapStartPurpose {
		var err error
		subject, err = oneTapStartGrantSubject(w.state.binding, w.state.execution.reservation.plan.snapshot(), payload)
		if err != nil {
			return w.fail(w.state.ctx, err)
		}
		userSubject = false
	}
	if w.state.binding.OperationID == oauthProxyStartPurpose {
		if w.state.featureApplyCommand == nil {
			return w.fail(w.state.ctx, invalidWork())
		}
		var err error
		subject, err = oauthProxyStartGrantSubject(w.state.binding, w.state.execution.reservation.plan.snapshot(), *w.state.featureApplyCommand, payload)
		if err != nil {
			return w.fail(w.state.ctx, err)
		}
		userSubject = false
	}
	if w.state.binding.OperationID == organizationInvitationSendOperation().OperationID || w.state.binding.OperationID == organizationInvitationResendOperation().OperationID {
		var err error
		var selected identity.UserID
		selected, err = organizationInvitationIssuanceSubject(w.state, w.state.execution.reservation.plan.snapshot(), payload)
		if err != nil {
			return w.fail(w.state.ctx, err)
		}
		subject = string(selected)
	}
	if d.plan.RegistrationUserID != "" {
		created := w.state.registrationUser
		if !validRegistrationIssuance(w.state.binding, w.state.execution.reservation.plan.snapshot()) || created == nil || created.ID != d.plan.RegistrationUserID || created.Validate(w.state.binding.TenantID) != nil || created.Status != identity.StatusActive || created.Version != 1 {
			return w.fail(w.state.ctx, invalidWork())
		}
		subject = string(created.ID)
	}
	if d.plan.ResetRecipientUserID != "" {
		var err error
		var selected identity.UserID
		selected, err = resetIssuanceSubject(w.state, w.state.execution.reservation.plan.snapshot(), payload)
		if err != nil {
			return w.fail(w.state.ctx, err)
		}
		subject = string(selected)
	}
	if d.plan.MagicLinkRecipientUserID != "" {
		var err error
		var selected identity.UserID
		selected, err = magicLinkIssuanceSubject(w.state, w.state.execution.reservation.plan.snapshot(), payload)
		if err != nil {
			return w.fail(w.state.ctx, err)
		}
		subject = string(selected)
		// A prospective recipient is a user that signup creates later; its
		// own admitted creation intent is its gate.
		userSubject = w.state.magicLinkRecipient == nil || w.state.magicLinkRecipient.prospective == nil
	}
	if d.plan.MFAContinuationUserID != "" {
		var err error
		var selected identity.UserID
		selected, err = magicLinkMFAIssuanceSubject(w, payload)
		if err != nil {
			return w.fail(w.state.ctx, err)
		}
		subject = string(selected)
	}
	if d.plan.RequiredPasswordChangeUserID != "" {
		selected, err := requiredPasswordChangeIssuanceSubject(w, payload)
		if err != nil {
			return w.fail(w.state.ctx, err)
		}
		subject = string(selected)
	}
	if payload.ID != v.CapabilityID || payload.Operation != string(v.Purpose) || payload.Tenant != string(w.state.binding.TenantID) || payload.Subject != subject || payload.Subject == "" || payload.Bearer || payload.MaxUses != v.MaxUses || payload.ExpiresAt != v.ExpiresAt {
		return w.fail(w.state.ctx, invalidWork())
	}
	// Grant is opaque, copied authority already validated by capability.Verify
	// under its owner's explicit limits. Reapplying unrelated defaults here
	// rejects valid profiles without strengthening the authenticated boundary.
	// Bind the complete verified envelope to the frozen declaration instead;
	// the enlisted issuer independently rechecks its selected policy at persist.
	if grant.EnvelopeDigest() == ([32]byte{}) || grant.EnvelopeDigest() != v.ProofFingerprint {
		return w.fail(w.state.ctx, invalidWork())
	}
	if userSubject {
		if err := requireIssuableUserSubject(w.state.ctx, w, w.state.binding.TenantID, subject); err != nil {
			return w.fail(w.state.ctx, err)
		}
	}
	d.grants[index], d.staged[index] = grant, true
	return nil
}

// CapabilityIssuanceBinding returns frozen original-command metadata only to
// this exact issuer during its recovery phase. It grants primary evidence reads,
// not signing, issuing, release, bearer retrieval or command terminalization.
func (w RecoveryWork) CapabilityIssuanceBinding(p CapabilityIssuanceContributor) (CapabilityIssuanceBinding, error) {
	if w.usable() != nil || w.state.plan.issuance == nil || w.state.entry.descriptor != w.state.plan.issuance.Contributor || !sameParticipant(w.state.entry.contributor, p) || w.state.work.state.execution == nil || w.state.work.state.execution.reservation == nil {
		return CapabilityIssuanceBinding{}, invalidWork()
	}
	s := w.state.work.state
	return CapabilityIssuanceBinding{Command: w.state.plan.binding, Plan: *cloneCapabilityIssuancePlan(w.state.plan.issuance), Fingerprint: w.state.plan.fingerprint, Generation: s.generation, PreviousGeneration: s.execution.reservation.journal.previousGeneration}, nil
}

func validateIssuanceContributor(b identity.CommandBinding, p *CapabilityIssuancePlan, entries []registeredContributor) (err error) {
	if p == nil {
		return nil
	}
	// Other command grammars may issue generic grants, but cannot enlist the
	// remotely settled logout purpose outside its dedicated issue binding.
	for _, grant := range p.Grants {
		if grant.Purpose == ssoBreakGlassConsumeID && (!validSSOBreakGlassIssueBinding(b) || !validSSOBreakGlassIssuance(p)) {
			return invalidPlan()
		}
		if grant.Purpose == ssoSAMLLogoutRelaySettlePurpose && !validSSOSAMLLogoutRelayIssueBinding(b) {
			return invalidPlan()
		}
		if grant.Purpose == oneTapCallbackPurpose && !validOneTapStartBinding(b) {
			return invalidPlan()
		}
		if grant.Purpose == oneTapLinkCallbackPurpose && !validOneTapLinkStartBinding(b) {
			return invalidPlan()
		}
		if grant.Purpose == oauthProxyForwardPurpose && !validOAuthProxyStartBinding(b) {
			return invalidPlan()
		}
	}
	defer func() {
		if recover() != nil {
			err = invalidPlan()
		}
	}()
	for _, e := range entries {
		if e.descriptor == p.Contributor {
			owner, ok := e.contributor.(CapabilityIssuanceContributor)
			if !ok || !sameParticipant(owner, owner) || owner.ValidateCapabilityIssuance(b, *cloneCapabilityIssuancePlan(p)) != nil {
				return invalidPlan()
			}
			return nil
		}
	}
	return invalidPlan()
}

func issuanceFresh(w Work) error {
	if w.state.issuance == nil {
		return nil
	}
	now, err := w.DatabaseTime(w.state.ctx)
	if err != nil {
		return err
	}
	for _, g := range w.state.issuance.plan.Grants {
		if !now.Before(g.ExpiresAt) {
			return invalidWork()
		}
	}
	return nil
}

func (c *Coordinator) persistCapabilityIssuance(w Work) (err error) {
	d := w.state.issuance
	if d == nil {
		return nil
	}
	if w.state.registrationAccepted || w.state.magicLinkRequestAccepted {
		if !neutralEffectsDeclared(w) || d.persisted {
			return invalidWork()
		}
		for _, staged := range d.staged {
			if staged {
				return invalidWork()
			}
		}
		return nil
	}
	if d.persisted || len(d.grants) != len(d.plan.Grants) {
		return invalidWork()
	}
	for _, staged := range d.staged {
		if !staged {
			return invalidWork()
		}
	}
	if err := issuanceFresh(w); err != nil {
		return err
	}
	for _, e := range w.state.execution.reservation.plan.contributors {
		if e.descriptor != d.plan.Contributor {
			continue
		}
		owner, ok := e.contributor.(CapabilityIssuanceContributor)
		if !ok {
			return invalidWork()
		}
		s := &capabilityIssuanceState{work: w, owner: owner, active: true}
		d.invocation = s
		defer func() {
			s.active = false
			d.invocation = nil
			if recover() != nil {
				err = identity.UnavailableError{}
			}
		}()
		if err := owner.PersistCapabilityIssuance(w.state.ctx, CapabilityIssuanceWork{state: s}); err != nil {
			_, _, _, safe := abortClassification(err)
			return safe
		}
		if w.state.rows != nil || w.usable() != nil {
			return identity.UnavailableError{}
		}
		d.persisted = true
		return nil
	}
	return invalidWork()
}

const (
	issuancePrivacyUnresolved int32 = iota
	issuancePrivacyStrict
	issuancePrivacyAbsent
	// issuancePrivacyPending is a pool registered before identity.users
	// existed; its first issuance resolves it from the live catalog.
	issuancePrivacyPending
)

// issuancePrivacy holds, per pool, the issuance privacy mode. Entries are
// never removed and only ever tighten (pending to a resolved mode, no-privacy
// to strict), and holding the pool keeps a closed pool's address from being
// reused by a new pool that would inherit its mode. A process opens few pools, so
// the retained entries stay bounded.
var issuancePrivacy sync.Map // *pgxpool.Pool -> int32

// ResolveIssuancePrivacy registers this pool for user-subject capability
// issuance and resolves whether issuance through every coordinator on it
// also refuses a user with a pending privacy operation; the resolution only
// ever tightens for the process's lifetime. The mode is held per pool, so two pools to one primary each need
// their own call; an unregistered pool refuses every user-subject issuance as
// UnavailableError. It reads the live catalog: with the privacy disposition
// column, issuance refuses an absent, inactive or privacy-pending user
// subject; without it no privacy operation can be pending, and issuance
// refuses an absent or inactive one. Called before identity.users exists, it
// registers the pool as pending, and the first issuance resolves it from the
// catalog it then reads, refusing as UnavailableError while identity.users is
// still absent. Every issuance re-asserts the schema it was resolved against:
// once the column appears under a pool resolved without it, the pool is
// upgraded in place, one way, to the privacy-checking mode, so a live privacy
// migration needs no restart and is never ignored. A strict pool never
// reverts; a schema dropped under it is refused as UnavailableError.
func ResolveIssuancePrivacy(ctx context.Context, pool *database.Pool) error {
	if ctx == nil || pool == nil || pool.Raw() == nil {
		return identity.InvalidInputError{Field: "issuance_privacy"}
	}
	if resolved, ok := issuancePrivacy.Load(pool.Raw()); ok && resolved.(int32) != issuancePrivacyPending {
		return nil
	}
	var users, present bool
	if err := pool.Raw().QueryRow(ctx, issuancePrivacyCatalogSQL).Scan(&users, &present); err != nil {
		return readFailure(ctx, err)
	}
	settleIssuancePrivacy(pool.Raw(), issuancePrivacyFromCatalog(users, present))
	return nil
}

const issuancePrivacyCatalogSQL = `SELECT pg_catalog.to_regclass('identity.users') IS NOT NULL,EXISTS(SELECT 1 FROM pg_catalog.pg_attribute
 WHERE attrelid=pg_catalog.to_regclass('identity.users') AND attname='privacy_disposition' AND NOT attisdropped)`

func issuancePrivacyFromCatalog(users, present bool) int32 {
	switch {
	case !users:
		return issuancePrivacyPending
	case present:
		return issuancePrivacyStrict
	default:
		return issuancePrivacyAbsent
	}
}

// settleIssuancePrivacy records a resolution without ever loosening one: a
// pending pool takes any mode, and nothing else changes here.
func settleIssuancePrivacy(key any, mode int32) int32 {
	actual, loaded := issuancePrivacy.LoadOrStore(key, mode)
	if !loaded {
		return mode
	}
	current := actual.(int32)
	if current == issuancePrivacyPending && mode != issuancePrivacyPending {
		if issuancePrivacy.CompareAndSwap(key, issuancePrivacyPending, mode) {
			return mode
		}
		current, _ = issuancePrivacyMode(key)
	}
	return current
}

func issuancePrivacyMode(key any) (int32, bool) {
	resolved, ok := issuancePrivacy.Load(key)
	if !ok {
		return issuancePrivacyUnresolved, false
	}
	return resolved.(int32), true
}

// ResolveIssuancePrivacy resolves the issuance privacy mode of this
// coordinator's primary; see the package function.
func (c *Coordinator) ResolveIssuancePrivacy(ctx context.Context) error {
	if c == nil {
		return identity.InvalidInputError{Field: "issuance_privacy"}
	}
	return ResolveIssuancePrivacy(ctx, c.pool)
}

// requireIssuableUserSubject share-locks the grant's user subject and refuses
// issuance unless that user exists, is active and, where the resolved mode
// includes privacy, has no privacy operation pending. A suspended,
// anonymization-pending, deletion-pending, deleted or absent user is never
// issued a capability. An unresolved mode refuses every user subject. A pool
// resolved without the privacy column re-asserts that absence in the same
// statement; once the column appears, the pool is upgraded to the strict mode
// in place and this issuance is decided strictly. The upgrade only tightens:
// strict never reverts, and a column dropped under strict is a query error.
func requireIssuableUserSubject(ctx context.Context, w Work, tenant identity.TenantID, subject string) error {
	if w.state.issuableUser != nil {
		return w.state.issuableUser(ctx, tenant, subject)
	}
	e := w.state.execution
	if e == nil || e.coordinator == nil || e.coordinator.pool == nil || e.coordinator.pool.Raw() == nil {
		return identity.UnavailableError{}
	}
	key := e.coordinator.pool.Raw()
	mode, ok := issuancePrivacyMode(key)
	if !ok {
		return identity.UnavailableError{}
	}
	if mode == issuancePrivacyPending {
		rows, err := w.Query(ctx, issuancePrivacyCatalogSQL)
		if err != nil {
			return readFailure(ctx, err)
		}
		var users, present bool
		scanned := rows.Next() && rows.Scan(&users, &present) == nil
		rows.Close()
		if err := rows.Err(); err != nil || !scanned {
			return readFailure(ctx, err)
		}
		if !users {
			return identity.UnavailableError{}
		}
		mode = settleIssuancePrivacy(key, issuancePrivacyFromCatalog(users, present))
	}
	if mode == issuancePrivacyAbsent {
		status, disposition, found, err := readIssuableUser(ctx, w, issuableUserWithoutPrivacySQL, tenant, subject)
		if err != nil {
			return err
		}
		if disposition != issuablePrivacyInstalled {
			return issuableUserDecision(status, disposition, found)
		}
		issuancePrivacy.CompareAndSwap(key, issuancePrivacyAbsent, issuancePrivacyStrict)
		mode = issuancePrivacyStrict
	}
	if mode != issuancePrivacyStrict {
		return identity.UnavailableError{}
	}
	status, disposition, found, err := readIssuableUser(ctx, w, issuableUserSQL, tenant, subject)
	if err != nil {
		return err
	}
	return issuableUserDecision(status, disposition, found)
}

// issuablePrivacyInstalled marks a pool resolved without the privacy column
// whose identity.users now has it.
const issuablePrivacyInstalled = "privacy-installed"

const issuableUserSQL = `SELECT status,privacy_disposition FROM identity.users WHERE tenant_id=$1 AND user_id=$2 FOR SHARE`

// The resolved absence is re-asserted under the same statement, so a privacy
// schema installed after resolution is never ignored.
const issuableUserWithoutPrivacySQL = `SELECT u.status,CASE WHEN EXISTS(SELECT 1 FROM pg_catalog.pg_attribute
 WHERE attrelid='identity.users'::regclass AND attname='privacy_disposition' AND NOT attisdropped) THEN '` + issuablePrivacyInstalled + `' ELSE 'idle' END
 FROM identity.users u WHERE u.tenant_id=$1 AND u.user_id=$2 FOR SHARE OF u`

func readIssuableUser(ctx context.Context, w Work, query string, tenant identity.TenantID, subject string) (string, string, bool, error) {
	rows, err := w.Query(ctx, query, string(tenant), subject)
	if err != nil {
		return "", "", false, readFailure(ctx, err)
	}
	var status, disposition string
	found := rows.Next() && rows.Scan(&status, &disposition) == nil
	rows.Close()
	if err := rows.Err(); err != nil {
		return "", "", false, readFailure(ctx, err)
	}
	return status, disposition, found, nil
}

func issuableUserDecision(status, disposition string, found bool) error {
	if !found || status != string(identity.StatusActive) || disposition != "idle" {
		return identity.ForbiddenError{}
	}
	return nil
}
