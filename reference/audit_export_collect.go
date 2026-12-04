package reference

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"

	audit "github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// M37's raw inspection ceiling is independent of permission-filtered output:
// a sequence of denied event classes must not turn one export into a full scan.
const auditExportMaxInspectedRecords = 10000

// auditExportDraft owns one bounded plaintext segment, not a stream, artifact,
// authorization or acknowledgement. Its consumer must clear content after use.
type auditExportDraft struct {
	content       []byte
	digest        [32]byte
	records       uint32
	next          auditListPosition
	userResources []byte
}

func (auditExportDraft) String() string { return "reference.auditExportDraft(redacted)" }

func (d auditExportDraft) GoString() string { return d.String() }

func (d auditExportDraft) LogValue() slog.Value { return slog.StringValue(d.String()) }

func (auditExportDraft) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

func (auditExportDraft) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// collectAuditExport consumes only the caller's exact committed query and
// authorized projector. Neither callback is allowed to retain the draft or
// introduce effects. Admission, current-grant checks and disclosure stay with
// the operation owner; this collector only traverses and encodes a segment.
func collectAuditExport(
	ctx context.Context,
	req AuditExportRequest,
	fields []AuditFieldName,
	start auditListPosition,
	fetch func(context.Context, auditListPosition) (auditpg.CommittedExportPage, error),
	project func(context.Context, audit.Record) (AuditProjection, bool, error),
) (out auditExportDraft, err error) {
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
		if err != nil {
			clear(out.content)
			out = auditExportDraft{}
		}
	}()
	invalid := identity.InvalidInputError{Field: "audit_export"}
	if !identity.AuditID(req.TenantID).Valid() || req.MaximumRecords == 0 || req.MaximumRecords > auditExportMaxRecords ||
		req.MaximumBytes == 0 || req.MaximumBytes > auditExportMaxBytes {
		return out, invalid
	}
	if !validAuditExportStart(start) {
		return out, identity.InvalidInputError{Field: "audit_export_cursor"}
	}
	if ctx == nil || fetch == nil || project == nil {
		return out, identity.UnavailableError{}
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	header, err := auditExportHeader(req.Format, fields)
	if err != nil {
		return out, err
	}
	out.content = header
	if uint64(len(out.content)) > req.MaximumBytes {
		return out, invalid
	}

	position := start
	inspected := 0
	for {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		page, err := fetch(ctx, position)
		if err != nil {
			if errors.Is(err, auditpg.ErrQuerySnapshotInvalid) {
				return out, identity.InvalidInputError{Field: "audit_export_cursor"}
			}
			return out, auditExportCollectionError(ctx, err, false)
		}
		if err := ctx.Err(); err != nil {
			return out, err
		}
		if !validAuditExportPage(page, position) {
			return out, identity.UnavailableError{}
		}
		if len(page.Page.Records) == 0 {
			out.digest = sha256.Sum256(out.content)
			return out, nil
		}
		for i, row := range page.Page.Records {
			if err := ctx.Err(); err != nil {
				return out, err
			}
			// Check source tenancy before invoking any permission callback.
			if row.Context().TenantID() != string(req.TenantID) || !identity.AuditID(row.ID()).Valid() {
				return out, identity.UnavailableError{}
			}
			after, err := audit.NewSnapshotCursor(row.RecordedAt(), row.ID(), page.Watermark)
			if err != nil || !auditExportCursorAdvances(position.after, after) {
				return out, identity.UnavailableError{}
			}
			inspected++
			projection, allowed, err := project(ctx, row)
			if err != nil {
				return out, auditExportCollectionError(ctx, err, true)
			}
			if err := ctx.Err(); err != nil {
				return out, err
			}
			if allowed {
				if projection.RecordID != identity.AuditID(row.ID()) || projection.TenantID != req.TenantID ||
					projection.EventType != row.Action() || !projection.OccurredAt.Equal(row.OccurredAt()) {
					return out, identity.UnavailableError{}
				}
				encoded, err := encodeAuditExportRecord(req.Format, fields, projection)
				if err != nil {
					clear(encoded)
					return out, identity.UnavailableError{}
				}
				if uint64(len(encoded)) > req.MaximumBytes-uint64(len(out.content)) {
					clear(encoded)
					if position == start {
						return out, invalid
					}
					// The candidate was inspected but not consumed. Resume after
					// the last encoded or hidden row, never after this candidate.
					out.next, out.digest = position, sha256.Sum256(out.content)
					return out, nil
				}
				out.content = appendAuditExportContent(out.content, encoded, int(req.MaximumBytes))
				clear(encoded)
				out.markResourceAuthority(row, projection.Fields)
				out.records++
			}
			position = auditListPosition{after: after, snapshot: [16]byte(page.Handle)}
			terminal := i == len(page.Page.Records)-1 && page.Page.Next.IsZero()
			atLimit := out.records == req.MaximumRecords || uint64(len(out.content)) == req.MaximumBytes || inspected == auditExportMaxInspectedRecords
			if terminal || atLimit {
				if !terminal {
					out.next = position
				}
				out.digest = sha256.Sum256(out.content)
				return out, nil
			}
		}
	}
}

// Store the additional subject grant by emitted ordinal. In particular, CSV
// formatting can render different opaque record IDs as the same cell.
func (d *auditExportDraft) markResourceAuthority(row audit.Record, fields []AuditProjectedField) {
	if d.records%8 == 0 {
		d.userResources = append(d.userResources, 0)
	}
	if row.Subject().Type() != "user" {
		return
	}
	for _, field := range fields {
		if field.Name == AuditResourceID && !field.Redacted {
			d.userResources[d.records/8] |= 1 << (d.records % 8)
			return
		}
	}
}

func validAuditExportStart(position auditListPosition) bool {
	if position.after.IsZero() {
		return position.snapshot == ([16]byte{})
	}
	if position.snapshot == ([16]byte{}) || position.after.Snapshot() == 0 || !identity.AuditID(position.after.RecordID()).Valid() {
		return false
	}
	parsed, err := audit.ParseCursor(position.after.String())
	return err == nil && parsed == position.after && len(position.after.String()) <= auditListCursorPositionBytes
}

func validAuditExportPage(page auditpg.CommittedExportPage, position auditListPosition) bool {
	if len(page.Page.Records) == 0 {
		return page.Page.Next.IsZero() && page.Handle == (auditpg.QuerySnapshotHandle{}) && page.Watermark == 0
	}
	if len(page.Page.Records) > int(audit.MaxQueryRecords) || page.Handle == (auditpg.QuerySnapshotHandle{}) || page.Watermark == 0 {
		return false
	}
	if !position.after.IsZero() && ([16]byte(page.Handle) != position.snapshot || page.Watermark != position.after.Snapshot()) {
		return false
	}
	// The native export contract retains a handle even on a terminal page.
	// A nonterminal Page.Next must be its last row, not a later page boundary.
	last := page.Page.Records[len(page.Page.Records)-1]
	after, err := audit.NewSnapshotCursor(last.RecordedAt(), last.ID(), page.Watermark)
	return err == nil && (page.Page.Next.IsZero() || page.Page.Next == after)
}

func auditExportCursorAdvances(previous, next audit.Cursor) bool {
	if previous.IsZero() {
		return true
	}
	return next.RecordedAt().After(previous.RecordedAt()) ||
		next.RecordedAt().Equal(previous.RecordedAt()) && next.RecordID() > previous.RecordID()
}

// Grow without leaving a stale plaintext backing array behind. The caller's
// byte ceiling bounds both the live draft and any temporary growth allocation.
func appendAuditExportContent(content, row []byte, maximum int) []byte {
	needed := len(content) + len(row)
	if needed > cap(content) {
		capacity := min(maximum, max(needed, 2*cap(content)))
		grown := make([]byte, len(content), capacity)
		copy(grown, content)
		clear(content)
		content = grown
	}
	return append(content, row...)
}

func auditExportCollectionError(ctx context.Context, err error, projector bool) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	if projector {
		if denied, ok := errors.AsType[identity.ForbiddenError](err); ok {
			return denied
		}
		if invalid, ok := errors.AsType[identity.InvalidInputError](err); ok {
			return invalid
		}
		if errors.Is(err, session.ErrUnauthenticated) {
			return session.ErrUnauthenticated
		}
	}
	return identity.UnavailableError{}
}
