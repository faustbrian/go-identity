package postgres

import (
	"context"
	"errors"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// BearerSessionService selects only native bearer aliases for one exact audience.
// Get uses the existing typed credential/result and complete native current
// source authority. It never falls back to browser lookups, accepts cookies,
// refreshes the source or extends an alias's original expiry. The pool is borrowed.
type BearerSessionService struct{ service *session.SessionService }

// NewBearerSessionService validates explicit selection without I/O. Install
// BearerAliasMigrationSource first. Audience must equal the configured native
// source profile; changing it cannot retarget an existing alias.
func NewBearerSessionService(pool *database.Pool, config SessionServiceConfig, audience string) (*BearerSessionService, error) {
	if audience == "" || audience != config.Validation.Audience {
		return nil, session.ErrInvalidInput
	}
	r, profile, err := newPasswordSessionReader(pool, config, false)
	if err != nil {
		return nil, err
	}
	reader := &bearerAliasReader{source: r, audience: audience}
	core, err := session.NewProfileSessionService(reader, config.Validation, session.AuthenticationVerified, nativeAdmissionCacheProfile("native-session-bearer-alias-v1", profile, audience))
	if err != nil {
		return nil, err
	}
	return &BearerSessionService{service: core}, nil
}

// Get rejects every transport except an explicit bearer credential. Invalid
// configuration/input returns InvalidInput; missing, expired or withdrawn aliases
// are unauthenticated, with no cookie fallback. Earlier deadlines win.
func (s *BearerSessionService) Get(ctx context.Context, request session.GetRequest) (session.GetResult, error) {
	if s == nil || s.service == nil || request.Credential.Kind() != session.CredentialBearer {
		return session.GetResult{}, session.ErrInvalidInput
	}
	return s.service.Get(ctx, request)
}

type bearerAliasReader struct {
	source   *primarySessionReader
	audience string
}

func (r *bearerAliasReader) ObserveSession(ctx context.Context, lookup session.SessionLookup) (session.SessionObservation, error) {
	if ctx == nil || r == nil || r.source == nil || !scopeID(string(lookup.TenantID)) || len(lookup.Digests) < 1 || len(lookup.Digests) > 4 {
		return session.SessionObservation{}, session.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, r.source.native.maximumDuration)
	defer cancel()
	start := r.source.clock.Now()
	var selected session.SessionObservation
	found := false
	for _, digest := range lookup.Digests {
		if digest.KeyVersion == 0 || digest.Sum == ([32]byte{}) {
			return session.SessionObservation{}, session.ErrInvalidInput
		}
		var id, version, user string
		var expires, issued time.Time
		err := r.source.native.pool.Raw().QueryRow(ctx, bearerAliasLookupSQL(r.source.native.schema), string(lookup.TenantID), int64(digest.KeyVersion), digest.Sum[:], r.audience).Scan(&id, &version, &issued, &expires, &user)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return session.SessionObservation{}, readError(ctx, err)
		}
		if found {
			return session.SessionObservation{}, session.ErrUnauthenticated
		}
		stored, err := r.source.native.Get(ctx, lookup.TenantID, id)
		if errors.Is(err, ErrRecordAbsent) {
			return session.SessionObservation{}, session.ErrUnauthenticated
		}
		if err != nil {
			return session.SessionObservation{}, err
		}
		spec, err := stored.Session.Bindings()
		if err != nil || stored.Revoked || stored.FamilyRevoked || string(spec.UserID) != user || strconv.FormatUint(spec.Version, 10) != version || spec.Audience != r.audience || !bearerAliasTimeValid(start, issued, expires) {
			return session.SessionObservation{}, session.ErrUnauthenticated
		}
		// Authority is proved on the immutable original record, not an alias
		// projection. Only afterwards substitute its lookup for core digest
		// matching, preserving IDs, versions, authentication and all lifetimes.
		observed, err := r.source.observeCredential(ctx, stored, start)
		if err != nil {
			return session.SessionObservation{}, err
		}
		spec.Lookup = digest
		observed.Session, err = session.NewSession(spec)
		if err != nil {
			return session.SessionObservation{}, session.ErrUnavailable
		}
		if expires.Before(observed.ValidUntil) {
			observed.ValidUntil = expires.UTC()
		}
		selected, found = observed, true
	}
	if !found {
		return session.SessionObservation{}, session.ErrUnauthenticated
	}
	return selected, nil
}

// bearerAliasTimeValid judges an alias read on the reader's application clock.
// The database clock stamped issued_at during the issuing Work, and expires_at
// derives from it, so database time reaches the application clock only through
// identity.DeadlineInstant: an alias stamped up to identity.MaximumStampLead
// ahead of the reader is admitted, a later one is refused, and its expiry is
// judged at the later of the two instants.
func bearerAliasTimeValid(start, issued, expires time.Time) bool {
	now, err := identity.DeadlineInstant(start, issued)
	return err == nil && now.Before(expires)
}
