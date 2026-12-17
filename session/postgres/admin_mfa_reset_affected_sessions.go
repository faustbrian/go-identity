package postgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

// lockAdminMFAResetAffectedSessions derives the complete local affected set,
// never a caller-selected subset. It is private and unselected, like the reset
// row stager. The coordinator's tenant mutation fence must already exclude
// native issuance/rotation; call before the actor's shared session fence, so
// all target session write locks are acquired in native C-collation order.
// Exact approval/administrator admission and MFA successor remain upstream.
// Locks stay in this Work through staging and commit; returning a plan does not
// grant independent approval, allow another Work or assert committed success.
func lockAdminMFAResetAffectedSessions(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, config Config, seed adminMFAResetSessionPlan) (adminMFAResetSessionPlan, error) {
	if ctx == nil || !validSchema(config.Schema) || config.MaximumDuration <= 0 || config.MaximumDuration > time.Minute || len(seed.rows) != 0 {
		return adminMFAResetSessionPlan{}, session.ErrInvalidSessionCommand
	}
	if err := seed.validate(); err != nil {
		return adminMFAResetSessionPlan{}, err
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return adminMFAResetSessionPlan{}, err
	}
	binding, fingerprint, generation, err := w.FeatureCommandIdentity(owner)
	if err != nil {
		return adminMFAResetSessionPlan{}, err
	}
	_, registration, lifecycle, err := w.FeatureScope(owner)
	if err != nil {
		return adminMFAResetSessionPlan{}, err
	}
	if binding != seed.binding || fingerprint != seed.fingerprint || generation != seed.generation || lifecycle != seed.lifecycle || registration.Operation != adminMFAResetSessionOperation() || registration.Contributor != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) {
		return adminMFAResetSessionPlan{}, session.ErrInvalidSessionCommand
	}
	bounded, cancel := context.WithTimeout(ctx, config.MaximumDuration)
	defer cancel()
	affected, err := readAdminMFAResetAffectedSessions(bounded, w, pgx.Identifier{config.Schema}.Sanitize(), seed.binding.TenantID, seed.binding.UserID, seed.lifecycle.BeforeVersion)
	if err != nil {
		return adminMFAResetSessionPlan{}, err
	}
	return newAdminMFAResetSessionPlan(seed.intent, seed.binding, seed.fingerprint, seed.generation, seed.lifecycle, affected)
}

// readAdminMFAResetAffectedSessions borrows only the supplied native query
// handle. Production lends the exact Work above; no pool/transaction is opened.
// session_owner_order(tenant_id,user_id,session_id) owns this traversal. Every
// active row, including expired/family-revoked and factor-independent rows, is
// decoded and locked. Bounds apply to the scanned set, not just selected rows;
// a 1025th row fails the whole operation rather than silently truncating it.
func readAdminMFAResetAffectedSessions[R SessionRows](ctx context.Context, q SessionQueryer[R], schema string, tenant identity.TenantID, user identity.UserID, before uint64) ([]adminMFAResetSessionRow, error) {
	if ctx == nil || !scopeID(string(tenant)) || !scopeID(string(user)) || before == 0 || before == ^uint64(0) {
		return nil, session.ErrInvalidSessionCommand
	}
	var affected []adminMFAResetSessionRow
	cursor, scanned := "", 0
	for {
		rows, err := q.Query(ctx, adminMFAResetAffectedSessionSQL(schema), string(tenant), string(user), cursor)
		if err != nil {
			return nil, err
		}
		page := 0
		for rows.Next() {
			var row primaryStoredRow
			if err = row.scan(rows); err != nil {
				break
			}
			page++
			scanned++
			if page > 16 || scanned > 1024 {
				err = identity.ConflictError{}
				break
			}
			stored, decodeErr := row.decode(tenant, "", nil)
			if decodeErr != nil {
				err = decodeErr
				break
			}
			spec, bindingErr := stored.Session.Bindings()
			if bindingErr != nil || spec.UserID != user || spec.SessionID <= cursor || stored.Revoked {
				err = ErrInvalidRecord
				break
			}
			var revoke bool
			revoke, err = adminMFAResetSessionAffected(stored.Session, tenant, user, before)
			if err != nil {
				break
			}
			cursor = spec.SessionID
			if revoke {
				affected = append(affected, adminMFAResetSessionRow{ID: spec.SessionID, Version: spec.Version})
			}
		}
		if err == nil {
			err = rows.Err()
		}
		rows.Close()
		if err != nil {
			return nil, err
		}
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		if page < 16 {
			return affected, nil
		}
	}
}

func adminMFAResetAffectedSessionSQL(schema string) string {
	// LEFT JOIN makes a corrupt/missing family fail the canonical row scanner,
	// rather than disappear from the complete subject set via an inner join.
	return `SELECT s.record::text,s.state,f.state,f.version::text,s.expires_at,s.tenant_id,s.session_id,s.user_id,s.family_id,s.version::text,s.family_version::text,s.digest_version,s.digest FROM ` + schema + `.sessions s LEFT JOIN ` + schema + `.families f USING(tenant_id,family_id,user_id) WHERE s.tenant_id=$1 AND s.user_id=$2 AND s.state='active' AND s.session_id>$3 ORDER BY s.session_id LIMIT 16 FOR UPDATE OF s`
}

func adminMFAResetSessionAffected(record session.Session, tenant identity.TenantID, user identity.UserID, before uint64) (bool, error) {
	s, err := record.Bindings()
	if err != nil || s.TenantID != tenant || s.UserID != user || before == 0 || before == ^uint64(0) {
		return false, ErrInvalidRecord
	}
	a, err := s.Authority.Bindings()
	if err != nil {
		return false, ErrInvalidRecord
	}
	// Applicability comes from native profiles, not from an arbitrary method
	// string or JSON field alone. OAuth/SSO also bind factor authority even at
	// single-factor assurance (oauth_session_admission, sso_oidc_session_access).
	requiresFactor := record.MFAAuthentication() != (session.MFAAuthentication{}) || s.Authentication.Kind == session.AuthenticationTrustedDevice
	switch s.Authentication.Kind {
	case session.AuthenticationVerified:
		switch s.Authentication.Proof.Method {
		case "password":
		case "passkey", "oauth", "sso-oidc", "sso-oauth2", "sso-saml":
			requiresFactor = true
		default:
			return false, ErrInvalidRecord
		}
	case session.AuthenticationOTP, session.AuthenticationMagicLink, session.AuthenticationTrustedDevice:
	case session.AuthenticationAnonymous:
		// Anonymous state carries no user authentication, so a user-bound
		// active session claiming it is corrupt, not merely unaffected.
		return false, ErrInvalidRecord
	default:
		return false, ErrInvalidRecord
	}
	if a.Factor.Present != requiresFactor || a.Passkey.Present != (s.Authentication.Proof.Method == "passkey") {
		return false, ErrInvalidRecord
	}
	if !a.Factor.Present {
		return false, nil
	}
	key, err := mfapg.FactorAuthorityKey(tenant, user)
	if err != nil || a.Factor.Binding.ScopeKey != key || a.Factor.Binding.Version > before {
		return false, ErrInvalidRecord
	}
	// factor_reset bumps the user aggregate (LIFECYCLE_CASCADES.md); both a
	// one-factor and all-factor reset invalidate every older bound generation,
	// not just sessions whose enrollment ID matches the selected factor ID.
	return true, nil
}
