package postgres

import (
	"bytes"
	"context"

	identity "github.com/faustbrian/go-identity"
)

type anonymousUpgradeProfileProgress struct {
	domain *AnonymousUpgradeProfileDomain
	intent AnonymousUpgradeProfileIntent
	after  identity.ProfileRecord
}

func completeProfileFields(schema identity.AttributeSchema) []string {
	fields := []string{"name", "image"}
	for _, field := range schema.Fields {
		fields = append(fields, field.Name)
	}
	return fields
}

func (d *AnonymousUpgradeProfileDomain) decode(q identity.ProfileQuery, registered registeredSchema, row profileRow) (identity.ProfileRecord, error) {
	return d.repository.decodeProfileRow(q, completeProfileFields(registered.schema), registered, row)
}

// Read captures optimistic source/target core versions and a commitment to the
// actual admitted anonymous display name from the primary. It authenticates no
// caller and does not authorize an upgrade. Native authentication, retention,
// risk, lifetime and explicit KeepSource policy remain required before Apply.
func (d *AnonymousUpgradeProfileDomain) Read(ctx context.Context, b identity.CommandBinding) (AnonymousUpgradeProfileIntent, error) {
	if ctx == nil || d == nil || d.repository == nil || b.ValidateFor(anonymousUpgradeOperation()) != nil || b.RecordID == string(b.UserID) {
		return AnonymousUpgradeProfileIntent{}, invalidAnonymousUpgradeProfile()
	}
	ctx, cancel := context.WithTimeout(ctx, d.repository.maximumDuration)
	defer cancel()
	q := identity.ProfileQuery{TenantID: b.TenantID, UserID: identity.UserID(b.RecordID)}
	anonymous, err := d.repository.GetAnonymousDisposal(ctx, identity.UserStatusQuery{TenantID: q.TenantID, UserID: q.UserID})
	if err != nil {
		return AnonymousUpgradeProfileIntent{}, err
	}
	read := func(q identity.ProfileQuery, schema registeredSchema) (identity.ProfileRecord, error) {
		row, err := scanProfileRow(d.repository.pool.Raw().QueryRow(ctx, profileSelect, string(q.TenantID), string(q.UserID)))
		if err != nil {
			return identity.ProfileRecord{}, readFailure(ctx, err)
		}
		return d.decode(q, schema, row)
	}
	source, err := read(q, d.source)
	if err != nil {
		return AnonymousUpgradeProfileIntent{}, err
	}
	name, err := anonymousUpgradeSourceName(d.source.schema, d.sourceField, source)
	if err != nil || anonymous.Authority.User != source.User {
		return AnonymousUpgradeProfileIntent{}, identity.ConflictError{}
	}
	target, err := read(identity.ProfileQuery{TenantID: b.TenantID, UserID: b.UserID}, d.target)
	if err != nil {
		return AnonymousUpgradeProfileIntent{}, err
	}
	if target.User.Status != identity.StatusActive {
		return AnonymousUpgradeProfileIntent{}, identity.ForbiddenError{}
	}
	i := AnonymousUpgradeProfileIntent{Binding: b, SourceVersion: source.User.Version, TargetVersion: target.User.Version, Configuration: d.configuration, NameDigest: anonymousUpgradeNameDigest(name)}
	if _, err := AnonymousUpgradeProfileFields(i); err != nil {
		return AnonymousUpgradeProfileIntent{}, err
	}
	return i, nil
}

func (d *AnonymousUpgradeProfileDomain) readWork(ctx context.Context, w Work, q identity.ProfileQuery, schema registeredSchema, lock string) (identity.ProfileRecord, error) {
	rows, err := w.Query(ctx, profileSelect+lock, string(q.TenantID), string(q.UserID))
	if err != nil {
		return identity.ProfileRecord{}, err
	}
	if !rows.Next() {
		rows.Close()
		return identity.ProfileRecord{}, w.fail(ctx, identity.ForbiddenError{})
	}
	row, err := scanProfileRow(rows)
	if err != nil {
		rows.Close()
		return identity.ProfileRecord{}, w.fail(ctx, err)
	}
	extra := rows.Next()
	rowErr := rows.Err()
	rows.Close()
	if extra || rowErr != nil {
		return identity.ProfileRecord{}, w.fail(ctx, identity.UnavailableError{})
	}
	record, err := d.decode(q, schema, row)
	if err != nil {
		return identity.ProfileRecord{}, w.fail(ctx, err)
	}
	return record, nil
}

// Apply derives the source value again and stages only the target's built-in
// display name through the existing complete-document profile writer. It runs
// solely in the original selected native upgrade invocation after provisional
// one-use consumption and before guest disposal. Source/target core versions,
// registered schema, original command and exact enlisted Repository must agree.
// Neither identity's security authority epochs, credentials, identifiers nor
// sessions are changed by this effect. Errors poison Work; success is provisional.
func (d *AnonymousUpgradeProfileDomain) Apply(ctx context.Context, w Work, p AnonymousUpgradeProfileContributor, command identity.Command, i AnonymousUpgradeProfileIntent) (identity.UserProfile, error) {
	if err := w.usable(); err != nil {
		return identity.UserProfile{}, err
	}
	fail := func(err error) (identity.UserProfile, error) { return identity.UserProfile{}, w.fail(w.state.ctx, err) }
	if ctx == nil || d == nil || d.repository == nil || i.Configuration != d.configuration || w.state.anonymousUpgradeProfile != nil || w.state.anonymousDisposal != nil || w.state.creation != nil || w.state.profile != nil || w.state.update != nil || w.state.status != nil || w.state.identifier != nil {
		return fail(invalidAnonymousUpgradeProfile())
	}
	if err := w.RequireFeatureCommand(ctx, p, command); err != nil {
		return identity.UserProfile{}, err
	}
	b, feature, life, err := w.FeatureScope(p)
	selected, required, selectionErr := anonymousUpgradeProfileSelection(p, command)
	if err != nil || selectionErr != nil || !required || selected != i || b != i.Binding || feature.Operation != anonymousUpgradeOperation() || p.Descriptor() != anonymousCreationDescriptor() || life.EventType != "anonymous.upgraded.v1" {
		return fail(invalidAnonymousUpgradeProfile())
	}
	if _, err := w.AnonymousUpgradeConsumption(p); err != nil {
		return fail(err)
	}
	enlisted := false
	for _, entry := range w.state.execution.reservation.plan.contributors {
		if entry.descriptor.Owner == "identity/postgres" && entry.contributor == d.repository {
			enlisted = true
		}
	}
	if !enlisted {
		return fail(invalidWork())
	}
	q := identity.ProfileQuery{TenantID: b.TenantID, UserID: identity.UserID(b.RecordID)}
	rows, err := w.Query(ctx, anonymousDisposalSelect()+" FOR UPDATE OF u", string(q.TenantID), string(q.UserID))
	if err != nil {
		return identity.UserProfile{}, err
	}
	anonymous, err := readAnonymousDisposal(identity.UserStatusQuery{TenantID: q.TenantID, UserID: q.UserID}, rows)
	rows.Close()
	if err != nil || anonymous.Authority.User.Status != identity.StatusActive || anonymous.Authority.User.Version != i.SourceVersion {
		return fail(identity.ConflictError{})
	}
	source, err := d.readWork(ctx, w, q, d.source, " FOR UPDATE OF u")
	if err != nil {
		return identity.UserProfile{}, err
	}
	name, err := anonymousUpgradeSourceName(d.source.schema, d.sourceField, source)
	if err != nil || source.User.Version != i.SourceVersion || anonymousUpgradeNameDigest(name) != i.NameDigest {
		return fail(identity.ConflictError{})
	}
	// This is an internal storage specification, not another profile command or
	// authorization path. persistAttributeUpdate owns the existing target CAS,
	// complete-document preservation and sole aggregate-version increment.
	spec := identity.ProfileUpdateCommand{Binding: b, ExpectedVersion: i.TargetVersion, Name: name}
	after, err := d.repository.persistAttributeUpdate(ctx, w, spec, d.target, attributeUpdateStorage{requireActive: true, writeProfile: true})
	if err != nil {
		return identity.UserProfile{}, err
	}
	w.state.anonymousUpgradeProfile = &anonymousUpgradeProfileProgress{domain: d, intent: i, after: after}
	return cloneStoredProfile(after.Profile), nil
}

func requireAnonymousUpgradeProfileEffect(ctx context.Context, w Work, p AnonymousUpgradeContributor, command identity.Command, disposal AnonymousDisposalIntent, final bool, repository *Repository) error {
	if err := w.usable(); err != nil {
		return err
	}
	if err := w.RequireFeatureExecutionCommand(ctx, p, command); err != nil {
		return err
	}
	i, required, err := anonymousUpgradeProfileSelection(p, command)
	progress := w.state.anonymousUpgradeProfile
	if err != nil || !required && progress != nil {
		return w.fail(w.state.ctx, invalidAnonymousUpgradeProfile())
	}
	if !required {
		return nil
	}
	if progress == nil || progress.domain.repository != repository || progress.intent != i || disposal.Snapshot.Authority.User.Version != i.SourceVersion || string(disposal.Snapshot.Authority.User.ID) != i.Binding.RecordID {
		return w.fail(w.state.ctx, invalidAnonymousUpgradeProfile())
	}
	if !final {
		return w.RequireFeatureCommand(ctx, p, command)
	}
	d := progress.domain
	actual, err := d.readWork(ctx, w, identity.ProfileQuery{TenantID: i.Binding.TenantID, UserID: i.Binding.UserID}, d.target, " FOR SHARE OF u")
	if err != nil {
		return err
	}
	wanted := progress.after
	a, ea := encodeAttributeDocument(d.target.schema, actual.Profile.AdditionalFields)
	b, eb := encodeAttributeDocument(d.target.schema, wanted.Profile.AdditionalFields)
	if actual.User != wanted.User || actual.Profile.Name != wanted.Profile.Name || actual.Profile.Image != wanted.Profile.Image || ea != nil || eb != nil || !bytes.Equal(a, b) {
		return w.fail(ctx, identity.ForbiddenError{})
	}
	return nil
}
