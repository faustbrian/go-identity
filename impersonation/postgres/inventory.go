package impersonationpostgres

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	"github.com/faustbrian/go-identity/session"
)

const grantInventoryAction = "identity.impersonation.list"

// GrantInventoryConfig borrows a fail-closed primary audit sink. Generate a
// distinct cursor key for this installation; rotating it invalidates old
// cursors without granting or revoking any access. The audit deadline must fit
// inside the existing native coordinator's operation deadline.
type GrantInventoryConfig struct {
	CursorKey            [32]byte
	AuditSink            audit.Sink
	AuditMaximumDuration time.Duration
	// Search enables exact actor or target filters. Install the dedicated
	// GrantInventorySearchMigrationSource before enabling it.
	Search bool
}

func (GrantInventoryConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("impersonation.GrantInventoryConfig(redacted)"))
}
func (GrantInventoryConfig) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (GrantInventoryConfig) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// GrantInventoryInput selects a bounded tenant-local page. Bearer carries
// the original ordinary password/TOTP cookie credential, not a child token.
// Limit is 1–100. Set at most one of ActorID and TargetID, and keep that
// exact filter and Limit unchanged when following a cursor.
type GrantInventoryInput struct {
	Tenant            identity.TenantID
	Bearer            authentication.BearerCredential
	Limit             int
	Cursor            string
	ActorID, TargetID identity.UserID
}

func (GrantInventoryInput) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("impersonation.GrantInventoryInput(redacted)"))
}
func (GrantInventoryInput) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (GrantInventoryInput) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// GrantInventoryService reads safe grant and derived-session metadata. It
// borrows the existing authenticated primary owner and owns no workers or
// credential authority.
type GrantInventoryService struct {
	native        *Service
	cursorKey     [32]byte
	auditBudget   time.Duration
	auditBuilder  *audit.Builder
	auditRecorder *audit.Recorder
	search        bool
}

func (GrantInventoryService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("impersonation.GrantInventoryService(redacted)"))
}
func (GrantInventoryService) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (GrantInventoryService) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// NewGrantInventoryService selects the existing fixed/configurable Denial or
// direct storage history and a primary access-audit sink. It performs no I/O
// and does not mount an HTTP endpoint.
func NewGrantInventoryService(native *Service, config GrantInventoryConfig) (*GrantInventoryService, error) {
	if native == nil || !native.denial || !native.selfStop || config.CursorKey == ([32]byte{}) || nilOwner(config.AuditSink) ||
		config.AuditMaximumDuration < time.Millisecond || config.AuditMaximumDuration > native.config.Coordinator.MaximumDuration {
		return nil, impersonation.ErrInvalidInput
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{Clock: native.config.Session.Validation.Clock.Now})
	if err != nil {
		return nil, impersonation.ErrInvalidInput
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{
		DropDescription: true, DropNetworkOrigin: true, DropUserAgent: true,
		AllowedAttributes: []string{"retention.class", "identity.access"},
	})
	if err != nil {
		return nil, impersonation.ErrInvalidInput
	}
	recorder, err := audit.NewRecorder(audit.RecorderConfig{Sink: config.AuditSink, Redactor: redactor, Mode: audit.DeliveryFailClosed})
	if err != nil {
		return nil, impersonation.ErrInvalidInput
	}
	return &GrantInventoryService{native: native, cursorKey: config.CursorKey, auditBudget: config.AuditMaximumDuration, auditBuilder: builder, auditRecorder: recorder, search: config.Search}, nil
}

// ListGrants returns one authorized page only after durable access audit and
// a final current authority check. Errors return no partial page or cursor.
// An audit success records an authorized primary read, not a claim that the
// page was received or that any listed child has online authority.
func (s *GrantInventoryService) ListGrants(ctx context.Context, input GrantInventoryInput) (out impersonation.GrantInventoryPage, err error) {
	defer func() {
		if recover() != nil {
			out, err = impersonation.GrantInventoryPage{}, identity.UnavailableError{}
		}
	}()
	if ctx == nil || s == nil || s.native == nil || !validStorageID(string(input.Tenant)) || input.Limit < 1 || input.Limit > 100 {
		return out, impersonation.ErrInvalidInput
	}
	filter := inventoryFilter{actorID: input.ActorID, targetID: input.TargetID}
	if err := filter.validate(input.Tenant); err != nil {
		return out, err
	}
	if filter.selected() && !s.search {
		return out, identity.UnavailableError{}
	}
	native := s.native
	bounded, cancel := context.WithTimeout(ctx, native.config.Coordinator.MaximumDuration)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return out, err
	}
	readConfig := native.config.Session
	auth := Authentication{Tenant: input.Tenant, Bearer: input.Bearer}
	actor, err := authenticateOrdinaryActor(bounded, native.sessions, readConfig, auth)
	if err != nil {
		return out, err
	}
	identityBinding, err := actor.observed.Session.Bindings()
	if err != nil || identityBinding.TenantID != input.Tenant {
		return out, identity.ForbiddenError{}
	}
	if err := s.authorize(bounded, identityBinding); err != nil {
		if errors.Is(err, identity.ForbiddenError{}) {
			if auditErr := s.auditRead(bounded, identityBinding, audit.OutcomeDenied); auditErr != nil {
				return out, auditErr
			}
		}
		return out, err
	}
	policy := native.config.Policy
	scope := inventoryCursorScope{tenant: input.Tenant, actor: identityBinding.UserID, policyID: policy.ID(), policyVersion: policy.Version(), limit: input.Limit, filter: filter}
	after, err := parseInventoryCursor(s.cursorKey, scope, input.Cursor)
	if err != nil {
		return out, err
	}
	entries, err := native.readFilteredGrantInventory(bounded, input.Tenant, after, input.Limit+1, readConfig.Validation.Clock.Now().UTC(), filter)
	if err != nil {
		return out, err
	}
	if err := actor.requireFresh(readConfig.Validation.Clock.Now()); err != nil {
		return out, err
	}
	if err := s.auditRead(bounded, identityBinding, audit.OutcomeSucceeded); err != nil {
		return out, err
	}
	if err := s.authorize(bounded, identityBinding); err != nil {
		return out, err
	}
	current, err := authenticateOrdinaryActor(bounded, native.sessions, readConfig, auth)
	if err != nil {
		return out, err
	}
	currentBinding, err := current.observed.Session.Bindings()
	if err != nil || currentBinding.TenantID != identityBinding.TenantID || currentBinding.UserID != identityBinding.UserID ||
		currentBinding.SessionID != identityBinding.SessionID || currentBinding.Version != identityBinding.Version ||
		currentBinding.FamilyID != identityBinding.FamilyID || currentBinding.FamilyVersion != identityBinding.FamilyVersion {
		return out, identity.ForbiddenError{}
	}
	if err := actor.requireFresh(readConfig.Validation.Clock.Now()); err != nil {
		return out, err
	}
	if err := bounded.Err(); err != nil {
		return out, err
	}
	if len(entries) > input.Limit {
		entries = entries[:input.Limit:input.Limit]
		out.NextCursor = encodeInventoryCursor(s.cursorKey, scope, entries[len(entries)-1].GrantID)
	}
	out.Entries = entries
	return out, nil
}

func (s *GrantInventoryService) authorize(ctx context.Context, actor session.SessionSpec) error {
	policy := s.native.config.Policy
	request := authorization.DecisionContext{
		PolicyRevision: authorization.Revision(policy.Version()),
		Request: authorization.Request{
			Subject:     authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(actor.UserID)},
			Action:      grantInventoryAction,
			Resource:    authorization.Resource{Type: "identity.impersonation.inventory", ID: "grants"},
			Tenant:      authorization.TenantID(actor.TenantID),
			Environment: authorization.Environment{Time: s.native.config.Session.Validation.Clock.Now().UTC()},
		},
	}
	if request.Validate() != nil {
		return identity.ForbiddenError{}
	}
	decision, err := s.native.config.Authorization.Decide(ctx, request)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return identity.UnavailableError{}
	}
	if decision.Outcome != authorization.Allow || decision.Revision != request.PolicyRevision {
		return identity.ForbiddenError{}
	}
	return nil
}

func (s *GrantInventoryService) auditRead(ctx context.Context, actor session.SessionSpec, outcome audit.Outcome) error {
	policy := s.native.config.Policy
	record, err := s.auditBuilder.Build(audit.RecordInput{
		OccurredAt: s.native.config.Session.Validation.Clock.Now().UTC(),
		Action:     grantInventoryAction,
		Outcome:    outcome,
		Actor:      audit.ActorInput{Kind: audit.ActorHuman, ID: string(actor.UserID)},
		Subject:    audit.SubjectInput{Type: "identity.impersonation.inventory", ID: "grants"},
		Context:    audit.ContextInput{TenantID: string(actor.TenantID)},
		Policy:     audit.PolicyMetadata{PolicyID: policy.ID(), Version: strconv.FormatUint(policy.Version(), 10)},
		Changes:    audit.ChangeSetInput{NoChange: true},
		Attributes: map[string]string{"retention.class": "protected", "identity.access": "administrative"},
	})
	if err != nil {
		return identity.UnavailableError{}
	}
	bounded, cancel := context.WithTimeout(ctx, s.auditBudget)
	defer cancel()
	result, err := s.auditRecorder.Submit(bounded, record)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil || bounded.Err() != nil || result.Disposition != audit.DeliveryPersisted {
		return identity.UnavailableError{}
	}
	return nil
}
