package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

var _ kernel.RequestKeyRecoveryContributor = (*expiryPhase)(nil)
var _ kernel.FeatureCommitContributor = (*expiryPhase)(nil)

func sessionFieldsForExpiry(p *expiryPhase) ([]identity.FeatureField, error) {
	if p.observed.ValidateAt(p.verified) != nil || !exactTime(p.started) || !exactTime(p.verified) || p.verified.Before(p.started) || !exactTime(p.until) || !p.until.After(p.verified) || p.until.Sub(p.started) > 20*time.Second || p.status.User.Validate(p.binding.TenantID) != nil || p.status.User.ID != p.binding.UserID || p.status.User.Status != identity.StatusActive || p.status.AuthorityVersion == 0 || p.position.Cutoff.After(p.started) {
		return nil, apikey.ErrInvalid
	}
	b, err := p.observed.Session.Bindings()
	if err != nil || b.TenantID != p.binding.TenantID || b.UserID != p.binding.UserID || p.until.After(expiryProofDeadline(p.observed.Session, p.cookie != nil)) {
		return nil, apikey.ErrInvalid
	}
	if p.cookie != nil {
		bound, ok := p.cookie.original.Binding()
		if !ok || bound != p.binding || p.cookie.original.Caller() != p.observed.Session || p.cookie.original.Validate(p.cookie.owner.config.Sessions, p.verified) != nil {
			return nil, apikey.ErrInvalid
		}
	}
	fields, err := sessionpg.OriginalSessionFields(p.observed.Session)
	if err != nil {
		return nil, err
	}
	intent, _ := p.intent.Fields()
	type authorityWire apikey.ConfigurationAuthorityBinding
	authorities := make([]authorityWire, len(p.authorities))
	for i, authority := range p.authorities {
		authorities[i] = authorityWire(authority)
	}
	wire, err := json.Marshal(struct {
		Intent                         []identity.FeatureField
		Position                       expiryPosition
		StatusVersion, StatusAuthority uint64
		Authorities                    []authorityWire
		Started, Verified, Until       time.Time
	}{intent, p.position, p.status.User.Version, p.status.AuthorityVersion, authorities, p.started, p.verified, p.until})
	if err != nil {
		return nil, apikey.ErrInvalid
	}
	digest := sha256.Sum256(wire)
	return append([]identity.FeatureField{{Name: "apikey.expiry.intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}}, fields...), nil
}

func (p *expiryPhase) admit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if c != p.command {
		return apikey.ErrDenied
	}
	if _, _, _, err := w.FeatureScope(p); err != nil {
		return err
	}
	if p.cookie != nil {
		if err := p.requireCookieActor(ctx, w, c); err != nil {
			return err
		}
	} else if err := p.requireBearerActor(ctx, w, c); err != nil {
		return err
	}
	for i, profile := range p.profiles {
		if err := p.requireConfiguration(ctx, w, profile, p.authorities[i]); err != nil {
			return err
		}
		if id := profile.Spec().ID; p.service.retainsConfiguration(id) {
			parent := p.authorities[i].Version
			if p.changed[id] {
				parent++
			}
			installed, err := p.service.requireInstalledRetainedTerminalAuthority(ctx, w, p.binding.TenantID, parent)
			if err != nil {
				return err
			}
			p.retainedInstalled = installed
		}
	}
	at, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if p.observed.ValidateAt(at) != nil || at.Before(p.started) || !at.Before(p.until) || p.position.Cutoff.After(at) {
		return apikey.ErrDenied
	}
	return nil
}

func (p *expiryPhase) requireBearerActor(ctx context.Context, w kernel.Work, c identity.Command) error {
	config := p.service.config()
	original := p.observed.Session
	spec, err := original.Bindings()
	if err != nil {
		return apikey.ErrDenied
	}
	bearer, ok := c.SessionToken()
	if !ok {
		return apikey.ErrDenied
	}
	token, err := session.ParseToken(bearer.Token())
	if err != nil {
		return apikey.ErrDenied
	}
	key, ok := config.LookupKeys[spec.Lookup.KeyVersion]
	if !ok {
		return apikey.ErrDenied
	}
	digest, err := token.Digest(key, string(spec.TenantID))
	if err != nil || digest.KeyVersion != spec.Lookup.KeyVersion || subtle.ConstantTimeCompare(digest.Sum[:], spec.Lookup.Sum[:]) != 1 {
		return apikey.ErrDenied
	}
	directory, credential, policy, err := sessionpg.OriginalSessionAdmission(config.Profile, original, p.binding)
	if err != nil {
		return apikey.ErrDenied
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return err
	}
	if _, err := w.RequireActiveActorCredential(ctx, p, credential); err != nil {
		return err
	}
	if err := w.RequireActiveUserStatus(ctx, p, p.status); err != nil {
		return err
	}
	if err := w.RequireActiveActorAuthorization(ctx, p, policy); err != nil {
		return err
	}
	if err := sessionpg.RequireSession(ctx, w, config.Session, original); err != nil {
		return err
	}
	return nil
}

func (p *expiryPhase) requireConfiguration(ctx context.Context, w kernel.Work, profile apikey.Configuration, authority apikey.ConfigurationAuthorityBinding) error {
	rows, err := w.Query(ctx, `SELECT authority_version::text,configuration_digest,enabled FROM identity_api_keys.configurations WHERE tenant_id=$1 AND configuration_id=$2 FOR UPDATE`, string(p.binding.TenantID), profile.Spec().ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		return apikey.ErrDenied
	}
	var version string
	var actual []byte
	var enabled bool
	if err := rows.Scan(&version, &actual, &enabled); err != nil {
		return err
	}
	if rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	want, err := configurationDigest(profile)
	expected := authority.Version
	if p.changed[profile.Spec().ID] {
		expected++
	}
	if err != nil || !enabled || version != strconv.FormatUint(expected, 10) || !bytes.Equal(actual, want[:]) {
		return apikey.ErrDenied
	}
	return nil
}

// The ordered keyset query is supported by existing indexes and bounds its
// result rows, not planner choice or rows examined. The extra row detects
// continuation only. Filtering expiry after the query avoids a decoded-record
// predicate or sort.
const expiryPageSQL = `SELECT key_id,convert_from(record,'UTF8') FROM identity_api_keys.keys WHERE tenant_id=$1 AND configuration_id=$2 AND key_id>$3 ORDER BY key_id LIMIT $4 FOR UPDATE`

// Work.Query caps raw results at 1MiB and 256 rows. Canonical records are
// bounded UTF-8 JSON; text projection avoids bytea's wire escaping. Including
// each 128-byte key ID keeps every subread below both native Work caps.
const expiryRowsPerRead = (1 << 20) / (maximumRecordBytes + 128)

type expiryRow struct {
	id   apikey.KeyID
	wire []byte
}

func (p *expiryPhase) page(ctx context.Context, w kernel.Work, profile apikey.Configuration, after apikey.KeyID, limit int) ([]expiryRow, error) {
	page := make([]expiryRow, 0, limit)
	for len(page) < limit {
		readLimit := min(limit-len(page), expiryRowsPerRead)
		rows, err := p.readExpiryRows(ctx, w, profile, after, readLimit)
		if err != nil {
			return nil, err
		}
		page = append(page, rows...)
		if len(rows) < readLimit {
			break
		}
		after = rows[len(rows)-1].id
	}
	return page, nil
}

func (p *expiryPhase) readExpiryRows(ctx context.Context, w kernel.Work, profile apikey.Configuration, after apikey.KeyID, limit int) ([]expiryRow, error) {
	rows, err := w.Query(ctx, expiryPageSQL, string(p.binding.TenantID), profile.Spec().ID, string(after), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	page := make([]expiryRow, 0, limit)
	prior := after
	for rows.Next() {
		if len(page) == limit {
			return nil, identity.UnavailableError{}
		}
		var row expiryRow
		var id string
		if err := rows.Scan(&id, &row.wire); err != nil {
			return nil, err
		}
		row.id, err = apikey.ParseKeyID(id)
		if err != nil || row.id <= prior || len(row.wire) > maximumRecordBytes {
			return nil, identity.UnavailableError{}
		}
		prior = row.id
		page = append(page, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return page, nil
}

func (p *expiryPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.admit(ctx, w, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	scope := expiryCursorScope(p.binding.TenantID, p.binding.UserID, p.profiles, p.binding.PolicyID, p.binding.PolicyVersion)
	remaining := int(p.request.Limit)
	var deleted uint32
	var next string
	for i, profile := range p.profiles {
		id := profile.Spec().ID
		if id < p.position.ConfigurationID {
			continue
		}
		after := apikey.KeyID("")
		if id == p.position.ConfigurationID {
			after = p.position.After
		}
		page, err := p.page(ctx, w, profile, after, remaining+1)
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		processed := len(page)
		if processed > remaining {
			processed = remaining
		}
		for _, row := range page[:processed] {
			// Retained and current keys share the configuration ID and page;
			// each row keeps its exact stored revision for decode and encode.
			record, rowProfile, err := p.service.storedRecord(id, row.wire, p.retainedInstalled && p.service.retainsConfiguration(id))
			if err != nil || record.ID != row.id {
				return identity.FeatureReceipt{}, identity.UnavailableError{}
			}
			var retainedUntil time.Time
			if p.service.isRetainedRevision(rowProfile) {
				retainedUntil = p.service.config().RetainedRevision.VerifyUntil
			}
			tombstone, changed, err := expiredTombstone(record, rowProfile, p.binding.TenantID, p.position.Cutoff, retainedUntil)
			if err != nil {
				return identity.FeatureReceipt{}, err
			}
			if changed {
				if p.authorities[i].Version == ^uint64(0) {
					return identity.FeatureReceipt{}, apikey.ErrDenied
				}
				wire, err := encodeRecord(tombstone, rowProfile)
				if err != nil {
					return identity.FeatureReceipt{}, err
				}
				n, err := w.Exec(ctx, `UPDATE identity_api_keys.keys SET record=$4 WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3 AND record=$5`, string(p.binding.TenantID), id, string(row.id), wire, row.wire)
				if err != nil {
					return identity.FeatureReceipt{}, err
				}
				if n != 1 {
					return identity.FeatureReceipt{}, identity.ConflictError{}
				}
				p.changed[id] = true
				deleted++
			}
			after = row.id
		}
		remaining -= processed
		if p.changed[id] {
			n, err := w.Exec(ctx, `UPDATE identity_api_keys.configurations SET authority_version=authority_version+1 WHERE tenant_id=$1 AND configuration_id=$2 AND authority_version=$3::numeric`, string(p.binding.TenantID), id, strconv.FormatUint(p.authorities[i].Version, 10))
			if err != nil {
				return identity.FeatureReceipt{}, err
			}
			if n != 1 {
				return identity.FeatureReceipt{}, identity.ConflictError{}
			}
		}
		if len(page) > processed || remaining == 0 && i < len(p.profiles)-1 {
			next, err = encodeExpiryCursor(scope, expiryPosition{ConfigurationID: id, After: after, Cutoff: p.position.Cutoff}, p.service.expiryCursorKeys())
			if err != nil {
				return identity.FeatureReceipt{}, err
			}
			break
		}
	}
	if err := p.persistResult(ctx, w, deleted, next); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: deleteExpiredOperation(), AfterVersion: 1}, nil
}

func (p *expiryPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	return p.admit(ctx, w, c)
}
