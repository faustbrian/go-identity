package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

type revokeSource struct {
	record session.Session
	until  time.Time
	csrf   bool
	// reference names a caller record too large to carry beside its target.
	// Work re-reads it and requires its exact version and canonical digest
	// before record is set; until then record is zero.
	reference *revokeCallerReference
}

// revokeCallerReference is the compact original caller: its session, exact
// version and the SHA-256 digest of its canonical stored record.
type revokeCallerReference struct {
	sessionID string
	version   uint64
	digest    [32]byte
}

// MapRevokeOneRequest freezes both original caller and target, including the
// caller's unchanged exclusive deadline, in the existing keyed command intent.
// Explicit canonical requests additionally retain their original event/schema;
// legacy request framing does not gain canonical publication.
// It performs no IO or authentication. The owned executor must validate opaque
// request custody against its configured SessionService before reservation;
// this structural projection cannot replace that request or grant permission.
func MapRevokeOneRequest(request session.RevokeOneRequest) (identity.Command, error) {
	native, ok := request.Command()
	one, targeted := revokeOneCommandScope(native)
	if !ok || !targeted || !sessionReadTime(request.ValidUntil()) {
		return identity.Command{}, session.ErrInvalidSessionCommand
	}
	target, err := MapCommand(native)
	if err != nil {
		return identity.Command{}, err
	}
	caller, err := mapRevokeSessionRecord(canonicalRevokeOneLegacyBinding(one.binding), request.Caller())
	if err != nil {
		return identity.Command{}, err
	}
	projection, _ := target.Feature()
	source, _ := caller.Feature()
	if len(projection.Fields)+len(source.Fields)+2 > 128 {
		// The full MFA self-target record exceeds the command's field bound
		// when duplicated. Retain it once, with an explicit original-source
		// reference. Never alias independently different source/target records.
		a, _, ae := encodeRecord(request.Caller())
		z, _, ze := encodeRecord(one.target)
		if ae != nil || ze != nil {
			return identity.Command{}, session.ErrInvalidSessionCommand
		}
		if bytes.Equal(a, z) {
			projection.Fields = append(projection.Fields, identity.FeatureField{Name: "caller.same-target", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}})
		} else {
			// A different MFA caller is retained as a compact reference that
			// the protected Work re-reads and fences against its exact record.
			spec, err := request.Caller().Bindings()
			if err != nil {
				return identity.Command{}, session.ErrInvalidSessionCommand
			}
			digest := sha256.Sum256(a)
			projection.Fields = append(projection.Fields,
				identity.FeatureField{Name: "caller.reference.session-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: spec.SessionID}},
				identity.FeatureField{Name: "caller.reference.version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: spec.Version}},
				identity.FeatureField{Name: "caller.reference.digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}})
		}
	} else {
		for _, f := range source.Fields {
			f.Name = "caller." + f.Name
			projection.Fields = append(projection.Fields, f)
		}
	}
	projection.Fields = append(projection.Fields, identity.FeatureField{Name: "caller.valid-until", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: request.ValidUntil().UTC().Format(storedTimeLayout)}})
	if _, strict := request.CSRFToken(); strict {
		projection.Fields = append(projection.Fields, identity.FeatureField{Name: "caller.csrf-required", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}})
	}
	return identity.NewFeatureCommand(projection)
}

// Decode two closed scalar records without weakening the original target-only
// contributor contract. A partially declared caller never becomes legacy mode.
func nativeRevokeIntent(command identity.Command) (session.SessionCommand, *revokeSource, error) {
	return nativeRevokeIntentFor(command, session.RevokeOneOperation())
}

func nativeCanonicalRevokeIntent(command identity.Command) (session.SessionCommand, *revokeSource, error) {
	native, source, err := nativeRevokeIntentFor(command, session.CanonicalRevokeOneOperation())
	if err != nil || source == nil {
		return session.SessionCommand{}, nil, session.ErrInvalidSessionCommand
	}
	return native, source, nil
}

func nativeRevokeIntentFor(command identity.Command, operation identity.FeatureOperation) (session.SessionCommand, *revokeSource, error) {
	fail := func() (session.SessionCommand, *revokeSource, error) {
		return session.SessionCommand{}, nil, session.ErrInvalidSessionCommand
	}
	projection, ok := command.Feature()
	if !ok || projection.Operation != operation {
		return fail()
	}
	target := projection
	target.Fields = nil
	caller := projection
	caller.Fields = nil
	caller.Binding = canonicalRevokeOneLegacyBinding(projection.Binding)
	caller.Operation = session.RevokeOneOperation()
	var until time.Time
	hasUntil := false
	csrf := false
	sameTarget := false
	var reference revokeCallerReference
	referenced := 0
	for _, f := range projection.Fields {
		if f.Name == "caller.reference.session-id" {
			if f.Value.Kind != identity.FeatureText || f.Value.Text == "" {
				return fail()
			}
			reference.sessionID, referenced = f.Value.Text, referenced+1
		} else if f.Name == "caller.reference.version" {
			if f.Value.Kind != identity.FeatureUint64 || f.Value.Uint64 == 0 {
				return fail()
			}
			reference.version, referenced = f.Value.Uint64, referenced+1
		} else if f.Name == "caller.reference.digest" {
			if f.Value.Kind != identity.FeatureBytes || len(f.Value.Bytes) != sha256.Size {
				return fail()
			}
			copy(reference.digest[:], f.Value.Bytes)
			referenced++
		} else if f.Name == "caller.same-target" {
			if f.Value.Kind != identity.FeatureBool || !f.Value.Bool {
				return fail()
			}
			sameTarget = true
		} else if f.Name == "caller.csrf-required" {
			if f.Value.Kind != identity.FeatureBool || !f.Value.Bool {
				return fail()
			}
			csrf = true
		} else if f.Name == "caller.valid-until" {
			if f.Value.Kind != identity.FeatureText {
				return fail()
			}
			var err error
			until, err = time.Parse(storedTimeLayout, f.Value.Text)
			if err != nil || !sessionReadTime(until) || until.UTC().Format(storedTimeLayout) != f.Value.Text {
				return fail()
			}
			hasUntil = true
		} else if strings.HasPrefix(f.Name, "caller.") {
			f.Name = strings.TrimPrefix(f.Name, "caller.")
			caller.Fields = append(caller.Fields, f)
		} else {
			target.Fields = append(target.Fields, f)
		}
	}
	targetCommand, err := identity.NewFeatureCommand(target)
	if err != nil {
		return fail()
	}
	var native session.SessionCommand
	if operation == session.CanonicalRevokeOneOperation() {
		native, err = nativeCanonicalRevokeOne(targetCommand)
	} else {
		b, record, decodeErr := nativeRevokeSessionRecord(targetCommand)
		if decodeErr != nil {
			return fail()
		}
		native, err = session.NewRevokeOneCommand(b, record)
	}
	if err != nil {
		return fail()
	}
	one, _ := revokeOneCommandScope(native)
	b, record := one.binding, one.target
	if referenced != 0 {
		dest, _ := record.Bindings()
		if referenced != 3 || sameTarget || len(caller.Fields) != 0 || !hasUntil || reference.sessionID == dest.SessionID || b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(dest.UserID) {
			return fail()
		}
		return native, &revokeSource{until: until, csrf: csrf, reference: &reference}, nil
	}
	if len(caller.Fields) == 0 && !hasUntil {
		if sameTarget {
			return fail()
		}
		if csrf {
			return fail()
		}
		return native, nil, nil
	}
	if !hasUntil {
		return fail()
	}
	source := record
	if sameTarget {
		if len(caller.Fields) != 0 {
			return fail()
		}
	} else {
		sourceCommand, err := identity.NewFeatureCommand(caller)
		if err != nil {
			return fail()
		}
		_, source, err = nativeRevokeSessionRecord(sourceCommand)
		if err != nil {
			return fail()
		}
	}
	spec, _ := source.Bindings()
	dest, _ := record.Bindings()
	if spec.Audience != dest.Audience || b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(spec.UserID) {
		return fail()
	}
	if spec.SessionID == dest.SessionID {
		a, _, _ := encodeRecord(source)
		z, _, _ := encodeRecord(record)
		if !bytes.Equal(a, z) {
			return fail()
		}
	}
	life, err := source.LifetimeAcross(spec.LastActivityAt)
	if err != nil || !until.After(spec.LastActivityAt) || until.After(life.ExpiresAt) {
		return fail()
	}
	if csrf {
		if _, err := source.CSRFState().Bindings(); err != nil {
			return fail()
		}
	}
	return native, &revokeSource{record: source, until: until, csrf: csrf}, nil
}

func (r *Repository) requireRevokeSource(ctx context.Context, w kernel.Work, b identity.CommandBinding, target session.Session, source *revokeSource) error {
	if ctx == nil {
		return session.ErrInvalidSessionCommand
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	if source.reference != nil {
		if err := r.resolveRevokeCallerReference(ctx, w, b, target, source); err != nil {
			return err
		}
	}
	spec, _ := source.record.Bindings()
	if err := r.requireRevokeRecordAuthority(ctx, w, source.record, b); err != nil {
		return err
	}
	destination, _ := target.Bindings()
	sourceVector, _ := spec.Authority.Bindings()
	targetVector, _ := destination.Authority.Bindings()
	if sourceVector.Organization.Present || targetVector.Organization.Present {
		for _, original := range []session.SessionSpec{spec, destination} {
			if err := r.requireIssueFamily(ctx, w, original, true); err != nil {
				return err
			}
		}
	}
	// Lock both session rows in one deterministic order before any shared source
	// lock. Cross-revocation must not hold A SHARE while waiting for B UPDATE.
	rows, err := w.Query(ctx, `SELECT session_id FROM `+r.schema+`.sessions WHERE tenant_id=$1 AND user_id=$2 AND session_id IN ($3,$4) ORDER BY session_id FOR UPDATE`, string(b.TenantID), string(b.UserID), spec.SessionID, destination.SessionID)
	if err != nil {
		return err
	}
	count := 0
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			break
		}
		count++
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return err
	}
	want := 2
	if spec.SessionID == destination.SessionID {
		want = 1
	}
	if count != want {
		return identity.ForbiddenError{}
	}
	if err = RequireSession(ctx, w, Config{Schema: strings.Trim(r.schema, "\""), MaximumDuration: r.maximumDuration}, source.record); err != nil {
		return err
	}
	if err := r.requireRevokeOrganization(ctx, w, r, b, source.record); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !now.Before(source.until) || beyondObservationCeiling(source.until, now) {
		return identity.ForbiddenError{}
	}
	return nil
}

// resolveRevokeCallerReference re-reads a referenced caller record and
// requires its exact version and canonical digest, then repeats the checks
// the decoder applies to a carried caller: same audience and actor, a live
// lifetime covering the original deadline, CSRF state when required and the
// caller's own admission. The read takes no lock; the ordered row locks and
// RequireSession that follow re-verify the full stored record.
func (r *Repository) resolveRevokeCallerReference(ctx context.Context, w kernel.Work, b identity.CommandBinding, target session.Session, source *revokeSource) error {
	return r.resolveRevokeCallerReferenceFrom(ctx, func(ctx context.Context, sql string, args ...any) (string, int, error) {
		rows, err := w.Query(ctx, sql, args...)
		if err != nil {
			return "", 0, err
		}
		var wire string
		found := 0
		for rows.Next() {
			found++
			if err = rows.Scan(&wire); err != nil {
				break
			}
		}
		if err == nil {
			err = rows.Err()
		}
		rows.Close()
		return wire, found, err
	}, b, target, source)
}

// revokeCallerRecordReader returns the matching stored record and how many
// rows matched, so tests can drive the same checks over a plain pool.
type revokeCallerRecordReader func(context.Context, string, ...any) (string, int, error)

func (r *Repository) resolveRevokeCallerReferenceFrom(ctx context.Context, read revokeCallerRecordReader, b identity.CommandBinding, target session.Session, source *revokeSource) error {
	ref := source.reference
	wire, found, err := read(ctx, `SELECT record::text FROM `+r.schema+`.sessions WHERE tenant_id=$1 AND user_id=$2 AND session_id=$3 AND version=$4::numeric AND state='active'`, string(b.TenantID), string(b.UserID), ref.sessionID, strconv.FormatUint(ref.version, 10))
	if err != nil {
		return err
	}
	if found != 1 {
		return identity.ForbiddenError{}
	}
	record, err := decodeRecord([]byte(wire))
	if err != nil {
		return identity.ForbiddenError{}
	}
	canonical, _, err := encodeRecord(record)
	if err != nil || sha256.Sum256(canonical) != ref.digest {
		return identity.ForbiddenError{}
	}
	spec, _ := record.Bindings()
	dest, _ := target.Bindings()
	if spec.SessionID != ref.sessionID || spec.Version != ref.version || spec.TenantID != b.TenantID || spec.UserID != b.UserID || spec.Audience != dest.Audience || string(b.ActorID) != string(spec.UserID) {
		return identity.ForbiddenError{}
	}
	life, err := record.Lifetime(spec.LastActivityAt)
	if err != nil || !source.until.After(spec.LastActivityAt) || source.until.After(life.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	if source.csrf {
		if _, err := record.CSRFState().Bindings(); err != nil {
			return identity.ForbiddenError{}
		}
	}
	if _, err := r.revokeRecordAdmission(record, b); err != nil {
		return err
	}
	source.record = record
	return nil
}
