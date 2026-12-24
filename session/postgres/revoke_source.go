package postgres

import (
	"bytes"
	"context"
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
		if ae != nil || ze != nil || !bytes.Equal(a, z) {
			return identity.Command{}, session.ErrInvalidSessionCommand
		}
		projection.Fields = append(projection.Fields, identity.FeatureField{Name: "caller.same-target", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}})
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
	for _, f := range projection.Fields {
		if f.Name == "caller.same-target" {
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
