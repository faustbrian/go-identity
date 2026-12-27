package postgres

import (
	"context"
	"encoding/base64"
	"errors"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

const oneTapRetirementDiscoveryMaxScan = 32

// OneTapRetirementDiscoveryRequest selects one committed provider-disable
// cascade and a bounded scan of this service's callback custody. Use an empty
// AfterFlowID to start. ScanLimit counts custody rows, not matches, and must be
// in [1, 32].
type OneTapRetirementDiscoveryRequest struct {
	SourceCommandID identity.CommandID
	CascadeID       identity.CascadeID
	AfterFlowID     identity.PreAuthTransactionID
	ScanLimit       uint16
}

// OneTapRetirementOrigin identifies one original flow of this service's
// selected provider. It is not permission to retire it; retirement
// independently authenticates the source, custody and pre-auth.
type OneTapRetirementOrigin struct {
	OriginCommandID identity.CommandID
	FlowID          identity.PreAuthTransactionID
	// OriginUserID is a signed-in link flow's initiating user, empty for an
	// anonymous flow.
	OriginUserID identity.UserID
}

// OneTapRetirementDiscoveryPage lists matching originals in Origins. Continue
// with NextAfterFlowID even if Origins is empty; it may name a nonmatching
// row. An empty cursor ends this traversal, not the cascade: reads pin no
// snapshot and do not rule out later custody writers.
type OneTapRetirementDiscoveryPage struct {
	Origins         []OneTapRetirementOrigin
	Scanned         uint16
	NextAfterFlowID identity.PreAuthTransactionID
	// Unattributed counts this link owner's unerased link rows without a
	// recorded user, which retirement cannot name and so skips. They expire.
	Unattributed uint16
	// NewerPolicy counts this service's unerased originals issued under a
	// later version of its policy. A newer rollout owns and retires them;
	// while none runs, their custody stays and needs operator attention.
	NewerPolicy uint16
}

// ListDisabledProviderOrigins discovers unerased originals of this service's
// selected provider after authenticating the committed disable cascade. It
// makes no provider calls or writes and opens no sealed custody.
func (s *OneTapStartService) ListDisabledProviderOrigins(ctx context.Context, operator *ProviderAuthorityOperator, r OneTapRetirementDiscoveryRequest) (OneTapRetirementDiscoveryPage, error) {
	if ctx == nil || s == nil || s.config == nil || s.pool == nil || s.pool.Raw() == nil || s.credentialProfile != oneTapSignedAssertion || operator == nil {
		return OneTapRetirementDiscoveryPage{}, identity.ForbiddenError{}
	}
	if r.ScanLimit == 0 || r.ScanLimit > oneTapRetirementDiscoveryMaxScan {
		return OneTapRetirementDiscoveryPage{}, identity.InvalidInputError{Field: "oauth_onetap_retirement_scan_limit"}
	}
	after := []byte{}
	if r.AfterFlowID != "" {
		if _, err := identity.ParsePreAuthTransactionID(string(r.AfterFlowID)); err != nil {
			return OneTapRetirementDiscoveryPage{}, identity.InvalidInputError{Field: "oauth_onetap_retirement_cursor"}
		}
		after, _ = base64.RawURLEncoding.Strict().DecodeString(string(r.AfterFlowID))
	}
	c := s.config()
	if c.ProviderAuthority == nil || c.ProviderAuthority.original == nil {
		return OneTapRetirementDiscoveryPage{}, identity.ForbiddenError{}
	}
	selected := c.ProviderAuthority.original()
	if operator.authority != selected.authority || operator.authority == nil || operator.authority.pool.Raw() != s.pool.Raw() {
		return OneTapRetirementDiscoveryPage{}, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, c.MaximumDuration)
	defer cancel()
	source := OneTapOriginRetirementRequest{SourceCommandID: r.SourceCommandID, CascadeID: r.CascadeID}
	if _, err := s.oneTapRetirementAdmission(ctx, operator.authority.pool.Raw().QueryRow(ctx,
		providerDisableCascadeReadSQL(operator.authority.cascadeTable), string(c.TenantID), string(r.SourceCommandID)), operator, source); err != nil {
		return OneTapRetirementDiscoveryPage{}, err
	}
	type row struct {
		flow, origin []byte
		erased       bool
		user         *string
	}
	n := int(r.ScanLimit)
	discovery := oneTapRetirementDiscoverySQL(c.Schema)
	if s.link != nil {
		discovery = oneTapLinkRetirementDiscoverySQL(c.Schema)
	}
	rows, err := s.pool.Raw().Query(ctx, discovery, string(c.TenantID), after, n+1)
	if err != nil {
		return OneTapRetirementDiscoveryPage{}, providerAuthorityFailure(ctx)
	}
	found := make([]row, 0, n+1)
	for rows.Next() {
		var next row
		targets := []any{&next.flow, &next.origin, &next.erased}
		if s.link != nil {
			targets = append(targets, &next.user)
		}
		if err := rows.Scan(targets...); err != nil {
			rows.Close()
			return OneTapRetirementDiscoveryPage{}, providerAuthorityFailure(ctx)
		}
		found = append(found, next)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return OneTapRetirementDiscoveryPage{}, providerAuthorityFailure(ctx)
	}
	scanned := min(n, len(found))
	// #nosec G115 -- scanned <= ScanLimit, a uint16 validated to 1..32 above.
	page := OneTapRetirementDiscoveryPage{Scanned: uint16(scanned)}
	for i := range scanned {
		flow, err := identity.ParsePreAuthTransactionID(base64.RawURLEncoding.EncodeToString(found[i].flow))
		if err != nil {
			return OneTapRetirementDiscoveryPage{}, providerAuthorityFailure(ctx)
		}
		if i == n-1 && len(found) > n {
			page.NextAfterFlowID = flow
		}
		if found[i].erased {
			continue
		}
		// Only this service's exact provider binding projects; another
		// provider's or mode's flow is Forbidden here and is not a target.
		record, err := sessionpg.ReadProviderPreAuth(ctx, s.pool.Raw(), c.Session, c.TenantID, flow, s.selected)
		var forbidden identity.ForbiddenError
		if errors.As(err, &forbidden) {
			continue
		}
		if err != nil {
			return OneTapRetirementDiscoveryPage{}, providerAuthorityFailure(ctx)
		}
		// A sibling origin or another policy shares this provider binding but
		// retirement through this service refuses it; it is not a target. An
		// earlier version of this service's policy is.
		bound, err := record.ProviderBindings()
		if err != nil {
			continue
		}
		switch s.oneTapRetirementPolicy(bound) {
		case oneTapRetirementPolicyNewer:
			page.NewerPolicy++
			continue
		case oneTapRetirementPolicyForeign:
			continue
		case oneTapRetirementPolicyAdmitted:
		}
		origin := OneTapRetirementOrigin{OriginCommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(found[i].origin)), FlowID: flow}
		if s.link != nil {
			// A link flow without its recorded user cannot be retired here.
			if found[i].user == nil || *found[i].user == "" {
				page.Unattributed++
				continue
			}
			origin.OriginUserID = identity.UserID(*found[i].user)
		}
		page.Origins = append(page.Origins, origin)
	}
	if err := identity.CallerCause(ctx); err != nil {
		return OneTapRetirementDiscoveryPage{}, err
	}
	return page, nil
}

// The primary key bounds the keyset scan. Erasure is filtered in Go so the
// LIMIT never walks every erased row; no ciphertext is selected.
func oneTapRetirementDiscoverySQL(schema string) string {
	return `SELECT flow_id,origin_command_id,erased_at IS NOT NULL FROM ` + rpQuotedSchema(schema) + `.onetap_callback_grants
 WHERE tenant_id=$1 AND flow_id>$2 ORDER BY flow_id LIMIT $3`
}

func oneTapLinkRetirementDiscoverySQL(schema string) string {
	return `SELECT flow_id,origin_command_id,erased_at IS NOT NULL,origin_user_id FROM ` + rpQuotedSchema(schema) + `.onetap_callback_grants
 WHERE tenant_id=$1 AND flow_id>$2 ORDER BY flow_id LIMIT $3`
}

// OneTapRetirementDrainProgress reports one Step. Retired counts originals this
// Step retired; Settled counts originals a callback or another command had
// already made terminal. Refused lists originals retirement denied as
// Forbidden or Conflict twice, each under a fresh command; they need operator
// attention and do not hold the cursor. AfterFlowID is the cursor for the next Step, and Exhausted
// ends this traversal. It is a local checkpoint, not a whole-consumer
// acknowledgement.
type OneTapRetirementDrainProgress struct {
	Exhausted        bool
	Retired, Settled uint64
	// Unattributed counts skipped link rows without a recorded user.
	Unattributed uint64
	// NewerPolicy counts skipped originals under a later policy version.
	NewerPolicy uint64
	Refused     []OneTapRetirementOrigin
	AfterFlowID identity.PreAuthTransactionID
}

// DrainDisabledProviderOrigins discovers one page of r and retires each target with
// a freshly minted command. A Forbidden or Conflict denial is retried once with
// another fresh command, because a denial replays forever under its own command ID;
// an original that lost a race to a callback then settles. Settled counts as
// done, and a second Forbidden or Conflict denial is reported in Refused while
// the cursor advances. On any transient, uncertain or unavailable outcome the
// Step returns the request cursor unchanged: run it again, and already finished targets settle without
// new effects. No drain state is stored; the caller keeps the cursor.
func (s *OneTapStartService) DrainDisabledProviderOrigins(ctx context.Context, operator *ProviderAuthorityOperator, r OneTapRetirementDiscoveryRequest) (OneTapRetirementDrainProgress, error) {
	page, err := s.ListDisabledProviderOrigins(ctx, operator, r)
	if err != nil {
		return OneTapRetirementDrainProgress{AfterFlowID: r.AfterFlowID}, err
	}
	progress := OneTapRetirementDrainProgress{AfterFlowID: r.AfterFlowID}
	for _, target := range page.Origins {
		outcome, err := s.retireOneTapDrainTarget(ctx, operator, r, target)
		if err != nil {
			return OneTapRetirementDrainProgress{AfterFlowID: r.AfterFlowID}, OneTapRetirementHeldError{Target: target, cause: err}
		}
		switch outcome {
		case oneTapDrainRetired:
			progress.Retired++
		case oneTapDrainSettled:
			progress.Settled++
		case oneTapDrainRefused:
			progress.Refused = append(progress.Refused, target)
		}
	}
	progress.Unattributed, progress.NewerPolicy = uint64(page.Unattributed), uint64(page.NewerPolicy)
	progress.AfterFlowID, progress.Exhausted = page.NextAfterFlowID, page.NextAfterFlowID == ""
	return progress, nil
}

// OneTapRetirementHeldError names the original that held a drain Step, with
// the cursor unchanged. Check errors.As for it first. It is an UnavailableError
// and also carries its cause, which is usually transient but can be a
// pre-reservation Forbidden or InvalidInput, or the caller's own context
// error. The same Target held across retries is a permanent mismatch, such as a
// retired envelope key or a changed configuration, profile, actor or schema.
// After confirming the key provider is healthy, report it and skip it by
// passing its FlowID as AfterFlowID; a traversal from an empty cursor retries
// it. Target identifies a row; it grants no authority.
type OneTapRetirementHeldError struct {
	Target OneTapRetirementOrigin
	cause  error
}

func (OneTapRetirementHeldError) Error() string { return "identity: One Tap retirement held" }

// Unwrap reports Unavailable plus the retirement's own cause.
func (e OneTapRetirementHeldError) Unwrap() []error {
	if e.cause == nil {
		return []error{identity.UnavailableError{}}
	}
	return []error{identity.UnavailableError{}, e.cause}
}

type oneTapDrainOutcome uint8

const (
	oneTapDrainRetired oneTapDrainOutcome = iota + 1
	oneTapDrainSettled
	oneTapDrainRefused
)

// A Forbidden or Conflict denial is retried once with a fresh command, since
// it replays forever under its own; a second such denial is a refusal. Any
// other outcome, including a transient failure the kernel journaled as
// NotCommitted, returns an error and holds the cursor. An abandoned uncertain command stays in progress until its
// coordinator lease expires; a fresh command meanwhile waits on its locks.
func (s *OneTapStartService) retireOneTapDrainTarget(ctx context.Context, operator *ProviderAuthorityOperator, r OneTapRetirementDiscoveryRequest, target OneTapRetirementOrigin) (oneTapDrainOutcome, error) {
	for range 2 {
		command, err := identity.NewCommandID()
		if err != nil {
			return 0, identity.UnavailableError{}
		}
		result, err := s.RetireDisabledProviderOrigin(ctx, operator, OneTapOriginRetirementRequest{
			CommandID: command, OriginCommandID: target.OriginCommandID, FlowID: target.FlowID, OriginUserID: target.OriginUserID,
			SourceCommandID: r.SourceCommandID, CascadeID: r.CascadeID,
		})
		switch {
		case err == nil && result.Outcome == identity.CommitOutcomeCommitted:
			return oneTapDrainRetired, nil
		case OneTapOriginRetirementSettled(result, err):
			return oneTapDrainSettled, nil
		case result.Outcome != identity.CommitOutcomeNotCommitted || !oneTapDefiniteRefusal(err):
			// The kernel also journals transient Apply failures as NotCommitted;
			// only an authority or conflict denial may become a refusal.
			if err == nil {
				err = identity.UnavailableError{}
			}
			return 0, err
		}
	}
	return oneTapDrainRefused, nil
}

func oneTapDefiniteRefusal(err error) bool {
	var forbidden identity.ForbiddenError
	var conflict identity.ConflictError
	return errors.As(err, &forbidden) || errors.As(err, &conflict)
}
