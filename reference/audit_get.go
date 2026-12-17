package reference

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference/internal/auditcustody"
	"github.com/faustbrian/go-identity/session"
)

const auditGetAction = "identity.audit.get"

// AuditInvestigationConfiguration selects native tenant-scoped investigation.
// The policy must decide the exact record, then event type, then each allowed
// field. The independent audit pools are borrowed deployment resources.
type AuditInvestigationConfiguration struct {
	Authorization   authorization.Service
	PolicyVersion   authorization.Revision
	MaximumDuration time.Duration
	Reason          string
	DigestKey       [32]byte
	// RetainInvestigationIntents stores sealed Search and List queries with
	// their protected access records. It requires the optional Audit grants.
	RetainInvestigationIntents bool
	// Export independently selects authorized, keyed native JSON Lines/CSV
	// downloads from retained investigations. Nil does not mount HTTP or
	// enable any export mutation or disclosure.
	Export *AuditExportConfiguration
	// CustodyDirectory is a private local parent for the bounded durable spool.
	CustodyDirectory string
	// Alerter receives identifier-free failure signals, honors the provided
	// context, and is required when the feature is selected.
	Alerter audit.Alerter
}

func (AuditInvestigationConfiguration) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.AuditInvestigationConfiguration(redacted)"))
}

func (AuditInvestigationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (AuditInvestigationConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// AuditGetRequest selects one exact record in the caller's authenticated tenant.
type AuditGetRequest struct {
	TenantID identity.TenantID
	RecordID identity.AuditID
}

// AuditGetResult contains a permission-filtered projection, never an Audit record.
type AuditGetResult struct{ Record AuditProjection }

// AuditFieldName identifies an independently governed field in a projection.
type AuditFieldName string

const (
	// AuditActorID selects the event's immediate actor identifier.
	AuditActorID AuditFieldName = "actor.id"
	// AuditSubjectID selects the event's audited subject/resource identifier.
	AuditSubjectID AuditFieldName = "subject.id"
)

// AuditProjectedField preserves an explicit redaction decision. Value is zero
// when redacted, regardless of the underlying identifier's value or presence.
type AuditProjectedField struct {
	Name     AuditFieldName
	Value    identity.AttributeScalar
	Redacted bool
}

// AuditProjection contains only permitted metadata and fixed typed fields.
// Fields is caller-owned; neither raw records nor payloads appear in results.
type AuditProjection struct {
	RecordID   identity.AuditID
	TenantID   identity.TenantID
	EventType  string
	OccurredAt time.Time
	Fields     []AuditProjectedField
}

// AuditInvestigator binds original cookie custody, not an authorized decision.
// Each read independently checks the unchanged primary session and policy.
type AuditInvestigator struct {
	state      *storeState
	credential session.Credential
}

func (AuditInvestigator) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.AuditInvestigator(redacted)"))
}

func (AuditInvestigator) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (AuditInvestigator) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// AuditInvestigation binds an ordinary cookie to the selected native service.
// Obtaining the handle performs no IO, and does not authenticate the caller.
func (f FeatureSet) AuditInvestigation(credential session.Credential) (AuditInvestigator, error) {
	if f.state == nil || credential.Kind() != session.CredentialCookie {
		return AuditInvestigator{}, identity.InvalidInputError{Field: "audit_investigator"}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed || f.state.features.auditInvestigation == nil {
		return AuditInvestigator{}, identity.UnavailableError{}
	}
	return AuditInvestigator{state: f.state, credential: credential}, nil
}

type auditInvestigation struct {
	reader   *auditpg.Store
	writer   *auditpg.Store
	custody  *auditcustody.Custody
	redactor audit.Redactor
	session  *session.SessionService
	clock    func() time.Time
	config   AuditInvestigationConfiguration
	recovery auditInvestigationRecovery
	export   *auditExportService
}

func composeAuditInvestigation(c StoreConfiguration, d ReferenceDependencies, native *sessionState) (*auditInvestigation, error) {
	if c.AuditInvestigation == nil {
		return nil, nil
	}
	o := *c.AuditInvestigation
	if native == nil || native.reader == nil || c.Session == nil || c.Session.Native.Execution.Clock == nil {
		return nil, identity.InvalidInputError{Field: "reference_audit_investigation_session"}
	}
	if o.Authorization == nil || o.PolicyVersion == 0 || o.MaximumDuration < time.Millisecond || o.MaximumDuration > 30*time.Second || !validAuditReadLabel(o.Reason) || o.DigestKey == ([32]byte{}) || o.Alerter == nil {
		return nil, identity.InvalidInputError{Field: "reference_audit_investigation_policy"}
	}
	if d.PostgreSQL == nil || d.AuditReader == nil || d.AuditWriter == nil || d.AuditReader == d.AuditWriter || d.AuditReader == d.PostgreSQL.Raw() || d.AuditWriter == d.PostgreSQL.Raw() {
		return nil, identity.InvalidInputError{Field: "reference_audit_investigation_pools"}
	}
	reader, err := auditpg.New(d.AuditReader, auditpg.Config{})
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_audit_investigation_reader"}
	}
	writer, err := auditpg.New(d.AuditWriter, auditpg.Config{MaxBatchRecords: 1})
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_audit_investigation_writer"}
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{DropDescription: true, DropNetworkOrigin: true, DropUserAgent: true,
		AllowedAttributes: []string{"retention.class", "query_projection_digest", "result_count", "result_bytes"}})
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_audit_investigation_redaction"}
	}
	custody, err := auditcustody.Open(o.CustodyDirectory, "audit-investigation-custody", writer, redactor)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "reference_audit_investigation_custody"}
	}
	startup, stop := context.WithTimeout(context.Background(), o.MaximumDuration)
	defer stop()
	pending, err := custody.Pending(startup)
	if err != nil {
		_ = custody.Close()
		return nil, identity.UnavailableError{}
	}
	selectedExport, err := composeAuditExport(o, d, native.auditExportSession)
	if err != nil {
		_ = custody.Close()
		return nil, err
	}
	// The native export service owns its frozen configuration.
	o.Export = nil
	g := &auditInvestigation{reader: reader, writer: writer, custody: custody, redactor: redactor, session: native.reader, clock: c.Session.Native.Execution.Clock.Now, config: o, export: selectedExport}
	if pending != 0 {
		g.recovery.failed.Add(1)
	}
	return g, nil
}

// AuditGet discloses one exact record only after its access audit is
// acknowledged and the original session and grants are rechecked.
func (f AuditInvestigator) AuditGet(ctx context.Context, req AuditGetRequest) (AuditGetResult, error) {
	return f.auditGet(ctx, req, nil)
}

func (f AuditInvestigator) auditGet(ctx context.Context, req AuditGetRequest, admit func(context.Context, identity.UserID) error) (out AuditGetResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = AuditGetResult{}, identity.UnavailableError{}
		}
	}()
	if !req.RecordID.Valid() {
		return out, identity.InvalidInputError{Field: "audit_record_id"}
	}
	tenant, err := audit.Tenant(string(req.TenantID))
	if err != nil {
		return out, identity.InvalidInputError{Field: "audit_tenant"}
	}
	work, done, err := f.state.enterFeature(ctx, true)
	if err != nil {
		return out, err
	}
	defer done()
	if f.state.tenants[string(req.TenantID)] == nil {
		return out, session.ErrUnauthenticated
	}
	g := f.state.features.auditInvestigation
	if g == nil {
		return out, identity.UnavailableError{}
	}
	work, cancel := context.WithTimeout(work, g.config.MaximumDuration)
	defer cancel()
	source := session.GetRequest{TenantID: req.TenantID, Credential: f.credential}
	observed, err := g.session.Get(work, source)
	if err != nil {
		return out, err
	}
	if !observed.Authenticated {
		return out, session.ErrUnauthenticated
	}
	original, err := observed.Session.Bindings()
	if err != nil || original.TenantID != req.TenantID || !freshAuditInvestigator(observed, g.clock()) {
		return out, identity.ForbiddenError{}
	}
	accessID, err := identity.NewCommandID()
	if err != nil {
		return out, identity.UnavailableError{}
	}
	access := auditPointAccess{auditReadAccess: auditReadAccess{owner: g, original: original, id: accessID, action: auditGetAction}, recordID: req.RecordID}
	if allowed, err := access.allow(work, "audit_record", string(req.RecordID), ""); err != nil || !allowed {
		return out, access.deny(work, err)
	}
	// Admission must use the current authenticated investigator and run before
	// any record lookup. Direct Go callers do not depend on HTTP quota.
	if admit != nil {
		if err := admit(work, original.UserID); err != nil {
			return out, err
		}
		if err := work.Err(); err != nil {
			return out, err
		}
		if !freshAuditInvestigator(observed, g.clock()) {
			return out, identity.ForbiddenError{}
		}
	}
	query, err := audit.NewQuery(audit.QueryInput{Tenant: tenant, RecordID: string(req.RecordID), Limit: 1})
	if err != nil {
		return out, identity.InvalidInputError{Field: "audit_record_id"}
	}
	page, err := g.reader.Query(work, query)
	if err != nil {
		return out, identity.UnavailableError{}
	}
	if len(page.Records) == 0 {
		return out, access.deny(work, nil)
	}
	record := page.Records[0]
	if len(page.Records) != 1 || string(req.RecordID) != record.ID() || string(req.TenantID) != record.Context().TenantID() {
		return out, identity.UnavailableError{}
	}
	if !validAuditReadLabel(record.Action()) {
		return out, access.deny(work, nil)
	}
	grants, err := access.grants(work, record.Action())
	if err != nil {
		return out, access.deny(work, err)
	}
	projection := projectAuditRecord(record, grants)
	encoded, err := json.Marshal(projection)
	if err != nil {
		return out, identity.UnavailableError{}
	}
	defer clear(encoded)
	if err := access.append(work, audit.OutcomeSucceeded, grants, 1, len(encoded)); err != nil {
		return out, err
	}
	if allowed, err := access.allow(work, "audit_record", string(req.RecordID), ""); err != nil || !allowed {
		return out, prohibitedAuditRead(err)
	}
	currentGrants, err := access.grants(work, record.Action())
	if err != nil || currentGrants != grants {
		return out, prohibitedAuditRead(err)
	}
	if err := access.recheckSession(work, source, observed); err != nil {
		return out, err
	}
	return AuditGetResult{Record: projection}, nil
}

func freshAuditInvestigator(result session.GetResult, now time.Time) bool {
	// The session may carry database-clock stamps leading this host; judge it
	// at the instant Get admitted it.
	at, err := result.Session.DeadlineInstant(now)
	if err != nil {
		return false
	}
	lifetime, err := result.Session.Lifetime(at)
	return result.Authenticated && err == nil && lifetime.Fresh && result.ValidateAt(now) == nil
}

func validAuditReadLabel(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func projectAuditRecord(record audit.Record, grants [2]bool) AuditProjection {
	fields := []AuditProjectedField{{Name: AuditActorID, Redacted: !grants[0]}, {Name: AuditSubjectID, Redacted: !grants[1]}}
	if grants[0] {
		fields[0].Value = identity.AttributeScalar{Kind: identity.AttributeString, String: record.Actor().ID()}
	}
	if grants[1] {
		fields[1].Value = identity.AttributeScalar{Kind: identity.AttributeString, String: record.Subject().ID()}
	}
	return AuditProjection{RecordID: identity.AuditID(record.ID()), TenantID: identity.TenantID(record.Context().TenantID()),
		EventType: record.Action(), OccurredAt: record.OccurredAt(), Fields: fields}
}

type auditPointAccess struct {
	auditReadAccess
	recordID identity.AuditID
}

type auditReadAccess struct {
	owner              *auditInvestigation
	original           session.SessionSpec
	id                 identity.CommandID
	action             string
	eventInvestigation identity.InvestigationID
	eventReason        string
}

func (a auditReadAccess) allow(ctx context.Context, kind, id, event string) (bool, error) {
	return a.allowAt(ctx, kind, id, event, a.owner.clock().UTC())
}

func (a auditReadAccess) allowAt(ctx context.Context, kind, id, event string, at time.Time) (bool, error) {
	resource := authorization.Resource{Type: authorization.ResourceType(kind), ID: authorization.ResourceID(id)}
	if event != "" {
		resource.Attributes = authorization.Attributes{"identity.audit.event-type": authorization.StringValue(event)}
	}
	c := authorization.DecisionContext{PolicyRevision: a.owner.config.PolicyVersion, CorrelationID: string(a.id), Request: authorization.Request{
		Tenant: authorization.TenantID(a.original.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(a.original.UserID)},
		Action: authorization.Action(a.action), Resource: resource, Environment: authorization.Environment{Time: at},
	}}
	decision, err := a.owner.config.Authorization.Decide(ctx, c)
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if err != nil || decision.Revision != c.PolicyRevision {
		return false, identity.UnavailableError{}
	}
	return decision.Outcome == authorization.Allow, nil
}

func (a auditReadAccess) recheckSession(ctx context.Context, source session.GetRequest, observed session.GetResult) error {
	current, err := a.owner.session.Get(ctx, source)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	now := a.owner.clock()
	next, err := current.Session.Bindings()
	original := a.original
	if err != nil || !freshAuditInvestigator(observed, now) || !freshAuditInvestigator(current, now) || original.Authority.CompareCurrent(next.Authority) != nil {
		return identity.ForbiddenError{}
	}
	original.Authority, next.Authority = session.AuthoritySnapshot{}, session.AuthoritySnapshot{}
	if original != next {
		return identity.ForbiddenError{}
	}
	return nil
}

func (a auditPointAccess) grants(ctx context.Context, event string) (grants [2]bool, err error) {
	allowed, err := a.allow(ctx, "audit_event", event, "")
	if err != nil || !allowed {
		return grants, prohibitedAuditRead(err)
	}
	grants[0], err = a.allow(ctx, "audit_field", string(AuditActorID), event)
	if err == nil {
		grants[1], err = a.allow(ctx, "audit_field", string(AuditSubjectID), event)
	}
	return grants, err
}

func prohibitedAuditRead(err error) error {
	if err != nil {
		return err
	}
	return identity.ForbiddenError{}
}

func (a auditPointAccess) deny(ctx context.Context, reason error) error {
	_ = a.append(ctx, audit.OutcomeDenied, [2]bool{}, 0, 0)
	return prohibitedAuditRead(reason)
}

func (a auditPointAccess) append(ctx context.Context, outcome audit.Outcome, grants [2]bool, count, size int) error {
	// Key the digest so a lower-privileged Audit reader cannot guess a
	// filtered record identifier or recover it from an access event.
	digest := hmac.New(sha256.New, a.owner.config.DigestKey[:])
	_, _ = fmt.Fprintf(digest, "%s\x00%d:%s%d:%s:%t:%t", auditGetAction, len(a.original.TenantID), a.original.TenantID, len(a.recordID), a.recordID, grants[0], grants[1])
	return a.appendEvidence(ctx, outcome, hex.EncodeToString(digest.Sum(nil)), count, size)
}

func (a auditReadAccess) appendEvidence(ctx context.Context, outcome audit.Outcome, digest string, count, size int) error {
	return a.appendEvidenceWith(ctx, outcome, digest, count, size, nil)
}

func (a auditReadAccess) appendEvidenceWith(ctx context.Context, outcome audit.Outcome, digest string, count, size int, paired func(context.Context, audit.Record) (audit.AppendResult, error)) (outErr error) {
	classification := audit.AppendRejected
	durableCopyPossible := false
	defer func() {
		if outErr != nil {
			if !durableCopyPossible {
				a.owner.recovery.custodyUnconfirmed.Store(true)
			}
			a.owner.signalRecovery(ctx, classification)
		}
	}()
	now := a.owner.clock().UTC()
	id := string(a.id)
	investigation, reason := id, a.owner.config.Reason
	if a.eventInvestigation != "" {
		investigation, reason = string(a.eventInvestigation), a.eventReason
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{Clock: func() time.Time { return now }, IDGenerator: func() (string, error) { return id, nil }})
	if err != nil {
		return identity.UnavailableError{}
	}
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: now, Action: a.action, Outcome: outcome, ReasonCode: reason,
		Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: string(a.original.UserID)},
		Subject: audit.SubjectInput{Type: "audit_investigation", ID: investigation},
		Context: audit.ContextInput{TenantID: string(a.original.TenantID)}, Changes: audit.ChangeSetInput{NoChange: true},
		Attributes: map[string]string{"retention.class": "protected", "query_projection_digest": digest, "result_count": strconv.Itoa(count), "result_bytes": strconv.Itoa(size)},
	})
	if err != nil {
		return identity.UnavailableError{}
	}
	record, err = a.owner.redactor.Redact(ctx, record)
	if err != nil {
		return identity.UnavailableError{}
	}
	var ack audit.AppendResult
	if paired == nil {
		ack, err = a.owner.custody.Append(ctx, record)
	} else {
		ack, err = a.owner.custody.AppendPaired(ctx, record, paired)
	}
	durableCopyPossible = !errors.Is(err, auditcustody.ErrRetentionUnconfirmed)
	if err != nil {
		classification = audit.AppendOutcomeOf(err)
		if classification == audit.AppendUnknown {
			return identity.UnknownCommitError{CommandID: a.id}
		}
		return identity.UnavailableError{}
	}
	if ack.RecordID != id || ack.Status != audit.AppendAccepted && ack.Status != audit.AppendDuplicate {
		classification = audit.AppendUnknown
		return identity.UnavailableError{}
	}
	return nil
}
