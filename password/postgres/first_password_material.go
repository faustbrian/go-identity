package passwordpostgres

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	primitive "github.com/faustbrian/go-password/v2"
)

// This private projection admits only the original joint first-set custody and
// exact kernel intent. The protected owner separately establishes the original
// session, fresh OTP/action, factor, risk and password-screening admission.
func (r *Repository) firstPasswordMaterial(c identity.Command, intent kernel.FirstPasswordIntent) (primitive.EncodedHash, error) {
	fail := func() (primitive.EncodedHash, error) { return primitive.EncodedHash{}, password.ErrPasswordWork }
	if r == nil || r.policy.Algorithm() == "" {
		return fail()
	}
	s, metadata := c.PasswordFirstSetFeature()
	hash, _, _, custody := c.PasswordFirstSetCustody()
	if !metadata || !custody || s.Operation != kernel.FirstPasswordRegistration().Operation || s.Binding.ValidateFor(s.Operation) != nil {
		return fail()
	}
	b, ref := s.Binding, intent.Credential
	if b.TenantID != ref.TenantID || b.UserID != ref.UserID || b.RecordID != string(ref.ID) || b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(b.UserID) {
		return fail()
	}
	fields, err := kernel.FirstPasswordFields(intent)
	if err != nil {
		return fail()
	}
	matched := 0
	for _, actual := range s.Fields {
		if !strings.HasPrefix(actual.Name, "first-password.") {
			continue
		}
		found := false
		for _, expected := range fields {
			if actual.Name != expected.Name {
				continue
			}
			a, e := actual.Value, expected.Value
			if a.Kind != e.Kind || a.Text != e.Text || a.Uint64 != e.Uint64 || a.Int64 != 0 || a.Bool || a.Bytes != nil || a.Time != (time.Time{}) {
				return fail()
			}
			found, matched = true, matched+1
			break
		}
		if !found {
			return fail()
		}
	}
	if matched != len(fields) {
		return fail()
	}
	return issuanceHash(hash.String(), r.policy)
}

func (r *Repository) firstPasswordMaterialScope(w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command, intent kernel.FirstPasswordIntent) (primitive.EncodedHash, error) {
	hash, err := r.firstPasswordMaterial(c, intent)
	if err != nil {
		return primitive.EncodedHash{}, err
	}
	s, _ := c.PasswordFirstSetFeature()
	b, feature, transition, err := w.FeatureScope(owner)
	if err != nil || b != s.Binding || feature != kernel.FirstPasswordRegistration() || transition != (kernel.LifecyclePlan{EventType: "password.set.v1", AfterVersion: 1}) {
		return primitive.EncodedHash{}, password.ErrPasswordWork
	}
	native, ok := owner.(kernel.FirstPasswordContributor)
	if !ok || native.Descriptor() != r.Descriptor() {
		return primitive.EncodedHash{}, password.ErrPasswordWork
	}
	selected, err := native.FirstPassword(c)
	if err != nil || selected != intent {
		return primitive.EncodedHash{}, password.ErrPasswordWork
	}
	return hash, nil
}

// applyFirstPasswordMaterial borrows only the actual protected first-password
// owner's active invocation, after that owner has established all admission.
// The kernel's exclusive user lock serializes coordinated credential writers.
// Any retained material, including a conflicting legacy ID, denies initial
// creation. This helper creates the exact kernel reference and immediately
// inserts version-one material in the SAME Work, never replacing or upserting.
// It opens no transaction and retains no journal or recovery authority. Every
// error must be returned to the coordinator so all provisional effects abort.
func (r *Repository) applyFirstPasswordMaterial(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command, intent kernel.FirstPasswordIntent) error {
	if ctx == nil || !r.configuredWriter() {
		return password.ErrPasswordWork
	}
	if err := w.RequireFeatureCommand(ctx, owner, c); err != nil {
		return err
	}
	hash, err := r.firstPasswordMaterialScope(w, owner, c, intent)
	if err != nil {
		return err
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	ref := intent.Credential
	rows, err := w.Query(bounded, firstPasswordMaterialAbsentSQL, string(ref.TenantID), string(ref.UserID))
	if err != nil {
		return readerFailure(bounded)
	}
	var exists bool
	valid := rows.Next() && rows.Scan(&exists) == nil && !rows.Next() && rows.Err() == nil
	rows.Close()
	if !valid {
		return readerFailure(bounded)
	}
	if exists {
		return password.ErrPasswordWork
	}
	if err := w.CreateFirstPasswordCredential(bounded, owner, c, intent); err != nil {
		return err
	}
	n, err := w.Exec(bounded, firstPasswordMaterialInsertSQL, string(ref.TenantID), string(ref.UserID), string(ref.ID), string(hash.Algorithm()), hash.String(), strconv.FormatUint(intent.Authority.UserAuthorityVersion, 10), strconv.FormatUint(intent.Authority.IdentifierAuthorityVersion, 10), strconv.FormatUint(intent.Authority.CredentialAuthorityVersion, 10))
	if err != nil {
		return readerFailure(bounded)
	}
	if n != 1 {
		return password.ErrPasswordWork
	}
	return bounded.Err()
}

const firstPasswordMaterialAbsentSQL = `SELECT EXISTS(SELECT 1 FROM identity_password.credentials WHERE tenant_id=$1 AND user_id=$2)`

const firstPasswordMaterialInsertSQL = `INSERT INTO identity_password.credentials(tenant_id,user_id,credential_id,version,algorithm,encoded_hash)
SELECT c.tenant_id,c.user_id,c.credential_id,1,$4,$5
FROM identity.credential_references c
JOIN identity.users u ON u.tenant_id=c.tenant_id AND u.user_id=c.user_id
WHERE c.tenant_id=$1 AND c.user_id=$2 AND c.credential_id=$3
AND c.kind=1 AND c.owner='identity/password' AND c.version=1 AND c.enabled AND c.expires_at IS NULL
AND u.status='active' AND u.authority_version=$6::numeric AND u.identifier_version=$7::numeric AND u.credential_version=$8::numeric
AND NOT EXISTS(SELECT 1 FROM identity_password.credentials p WHERE p.tenant_id=c.tenant_id AND p.user_id=c.user_id)`

// The protected owner's final check must call this after its original proof and
// current admission checks. It does not refresh or authenticate those facts.
// Original command custody, current epochs/reference and the exact version-one
// verifier must still agree after every required native effect was persisted.
func (r *Repository) checkFirstPasswordMaterialCommit(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, c identity.Command, intent kernel.FirstPasswordIntent) error {
	if ctx == nil || !r.configuredWriter() {
		return password.ErrPasswordWork
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, c); err != nil {
		return err
	}
	hash, err := r.firstPasswordMaterialScope(w, owner, c, intent)
	if err != nil {
		return err
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	ref := intent.Credential
	rows, err := w.Query(bounded, firstPasswordMaterialFinalSQL, string(ref.TenantID), string(ref.UserID), string(ref.ID), string(hash.Algorithm()), hash.String(), strconv.FormatUint(intent.Authority.UserAuthorityVersion, 10), strconv.FormatUint(intent.Authority.IdentifierAuthorityVersion, 10), strconv.FormatUint(intent.Authority.CredentialAuthorityVersion, 10))
	if err != nil {
		return readerFailure(bounded)
	}
	var matches bool
	valid := rows.Next() && rows.Scan(&matches) == nil && !rows.Next() && rows.Err() == nil
	rows.Close()
	if !valid {
		return readerFailure(bounded)
	}
	if !matches {
		return password.ErrPasswordWork
	}
	return bounded.Err()
}

const firstPasswordMaterialFinalSQL = `SELECT EXISTS(
SELECT 1 FROM identity_password.credentials p
JOIN identity.credential_references c ON c.tenant_id=p.tenant_id AND c.user_id=p.user_id AND c.credential_id=p.credential_id
JOIN identity.users u ON u.tenant_id=p.tenant_id AND u.user_id=p.user_id
WHERE p.tenant_id=$1 AND p.user_id=$2 AND p.credential_id=$3
AND p.version=1 AND p.algorithm=$4 AND p.encoded_hash=$5
AND c.kind=1 AND c.owner='identity/password' AND c.version=1 AND c.enabled AND c.expires_at IS NULL
AND u.status='active' AND u.authority_version=$6::numeric AND u.identifier_version=$7::numeric AND u.credential_version=$8::numeric
AND NOT EXISTS(SELECT 1 FROM identity.credential_references other WHERE other.tenant_id=c.tenant_id AND other.user_id=c.user_id AND other.kind=1 AND other.credential_id<>c.credential_id))`
