package reference

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"github.com/faustbrian/go-authentication/v2"

	"context"
	"errors"
	"fmt"
	"github.com/faustbrian/go-authorization/v3"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// HTTPUserStatusAdministrationConfiguration selects one or both HTTPS status
// operations over the already-selected direct status owner. Supply exact mapped
// HTTPS origins. When another selected feature owns the shared administrative
// quota, leave AdminNamespace, AdminKey and Denied unset to borrow that quota.
type HTTPUserStatusAdministrationConfiguration struct {
	Ban, Unban bool
	// Suspend and Restore select /v1/user/suspend and /v1/user/restore over
	// the same keyed status owner. A suspension is distinct from a ban.
	Suspend, Restore bool
	// UpdateAdmin selects /v1/user/update-admin over the composed
	// UserStatusAdministration.UpdateAdmin owner.
	UpdateAdmin bool
	// Create selects /v1/user/create over the composed
	// UserStatusAdministration.Create owner.
	Create bool
	// Get and List select GET /v1/user/get and /v1/user/list over the
	// composed UserStatusAdministration.Directory owner.
	Get, List      bool
	TrustedOrigins []identityhttp.Origin
	AdminNamespace string
	AdminKey       [32]byte
	Denied         func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPUserStatusAdministrationConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.HTTPUserStatusAdministrationConfiguration(redacted)"))
}

func (HTTPUserStatusAdministrationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

func (HTTPUserStatusAdministrationConfiguration) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type userStatusHTTPState struct {
	ban, unban       bool
	suspend, restore bool
	updateAdmin      bool
	create           bool
	get, list        bool
	origins          []identityhttp.Origin
	cookie           string
	admin            *organizationhttp.AdminRateLimiter
	ownsAdmin        bool
}

func (n *userStatusAdministrationState) closeHTTP() {
	if n != nil && n.http != nil && n.http.ownsAdmin {
		_ = n.http.admin.Close()
	}
}

func composeUserStatusHTTP(c StoreConfiguration, n *userStatusAdministrationState, rate *httpRateState, org *organizationHTTPState, directory *directorySyncState, scim *managedSCIMCreateState, impersonation *impersonationState) error {
	h := c.HTTPUserStatusAdministration
	if h == nil {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_user_status"}
	if n == nil || n.http != nil || c.PasswordSignin == nil || c.HTTPRate == nil || rate == nil {
		return invalid
	}
	cookie, err := c.PasswordSignin.Native.Issuance.Cookie.DeletionAttributes()
	if err != nil {
		return invalid
	}
	if h.UpdateAdmin && n.update == nil || h.Create && n.create == nil || (h.Get || h.List) && n.directory == nil {
		return invalid
	}
	selected := &userStatusHTTPState{ban: h.Ban, unban: h.Unban, suspend: h.Suspend, restore: h.Restore, updateAdmin: h.UpdateAdmin, create: h.Create, get: h.Get, list: h.List, origins: slices.Clone(h.TrustedOrigins), cookie: cookie.Name}
	options := organizationhttp.AdminRateConfig{
		Shared: rate.backend, Namespace: h.AdminNamespace, Key: h.AdminKey, Denied: h.Denied,
		Now: time.Now, MaximumDuration: c.HTTPRate.MaximumDuration,
	}
	selected.admin, selected.ownsAdmin, err = selectReferenceAdminRate(options, referenceAdminRateCandidates(org, directory, scim, impersonation))
	if err != nil {
		return invalid
	}
	n.http = selected
	return nil
}

func referenceAdminRateCandidates(org *organizationHTTPState, directory *directorySyncState, scim *managedSCIMCreateState, impersonation *impersonationState) []*organizationhttp.AdminRateLimiter {
	candidates := make([]*organizationhttp.AdminRateLimiter, 0, 5)
	if org != nil {
		candidates = append(candidates, org.admin)
	}
	if directory != nil {
		candidates = append(candidates, directory.admin)
	}
	if scim != nil {
		candidates = append(candidates, scim.rate)
	}
	if impersonation != nil {
		candidates = append(candidates, impersonation.admin)
	}
	return candidates
}

func selectReferenceAdminRate(options organizationhttp.AdminRateConfig, candidates []*organizationhttp.AdminRateLimiter) (*organizationhttp.AdminRateLimiter, bool, error) {
	var existing *organizationhttp.AdminRateLimiter
	for _, candidate := range candidates {
		if candidate == nil {
			continue
		}
		if !candidate.Configured() || existing != nil && existing != candidate {
			return nil, false, identityhttp.ErrInvalidInput
		}
		existing = candidate
	}
	if existing != nil {
		if options.Namespace != "" || options.Key != ([32]byte{}) || options.Denied != nil {
			return nil, false, identityhttp.ErrInvalidInput
		}
		return existing, false, nil
	}
	owner, err := organizationhttp.NewAdminRateLimiter(options)
	return owner, err == nil, err
}

func (s *Server) userStatusFeature(network identityhttp.NetworkConfig) (*identityhttp.Feature, error) {
	n := s.state.features.userStatusAdministration
	if n == nil || n.http == nil {
		return nil, nil
	}
	h := n.http
	var writes *identityhttp.Feature
	if h.ban || h.unban || h.suspend || h.restore || h.updateAdmin || h.create {
		feature, err := sessionhttp.NewAdminUserStatusFeature(sessionhttp.AdminUserStatusConfig{
			Ban: h.ban, Unban: h.unban, Suspend: h.suspend, Restore: h.restore, Suspension: httpUserStatusOwner{state: s.state}, UpdateAdmin: h.updateAdmin, Update: httpUserStatusOwner{state: s.state}, Create: h.create, Creation: httpUserStatusOwner{state: s.state}, Network: network, TrustedOrigins: h.origins, OriginalCookieName: h.cookie,
			Native: httpUserStatusOwner{state: s.state}, Rate: h.admin, MaximumDuration: n.status.Query.MaximumDuration,
		})
		if err != nil {
			return nil, err
		}
		writes = &feature
	}
	if !h.get && !h.list {
		return writes, nil
	}
	reads, err := sessionhttp.NewAdminUserReadFeature(sessionhttp.AdminUserReadConfig{
		Network: network, OriginalCookieName: h.cookie, Native: httpUserStatusOwner{state: s.state}, Rate: h.admin,
		MaximumDuration: n.status.Query.MaximumDuration, Get: h.get, List: h.list,
	})
	if err != nil {
		return nil, err
	}
	return combineCoreAccountHTTPFeatures(writes, &reads)
}

type httpUserStatusOwner struct{ state *storeState }

func (s httpUserStatusOwner) BanUserWithAdmission(ctx context.Context, input sessionhttp.AdminUserStatusInput, admit func(context.Context, identity.UserID) error) (identity.UserStatusResult, error) {
	return s.change(ctx, adminUserBanAction, input, admit)
}

// SuspendUserWithAdmission imposes a suspension through the keyed owner.
func (s httpUserStatusOwner) SuspendUserWithAdmission(ctx context.Context, input sessionhttp.AdminUserStatusInput, admit func(context.Context, identity.UserID) error) (identity.UserStatusResult, error) {
	return s.change(ctx, userSuspendAction, input, admit)
}

// RestoreUserWithAdmission lifts only a suspension through the keyed owner.
func (s httpUserStatusOwner) RestoreUserWithAdmission(ctx context.Context, input sessionhttp.AdminUserStatusInput, admit func(context.Context, identity.UserID) error) (identity.UserStatusResult, error) {
	return s.change(ctx, userRestoreAction, input, admit)
}

func (s httpUserStatusOwner) UnbanUserWithAdmission(ctx context.Context, input sessionhttp.AdminUserStatusInput, admit func(context.Context, identity.UserID) error) (identity.UserStatusResult, error) {
	return s.change(ctx, adminUserUnbanAction, input, admit)
}

func (s httpUserStatusOwner) change(ctx context.Context, action string, input sessionhttp.AdminUserStatusInput, admit func(context.Context, identity.UserID) error) (result identity.UserStatusResult, err error) {
	defer func() {
		if recover() != nil {
			result, err = identity.UserStatusResult{}, identity.UnavailableError{}
		}
	}()
	request, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return result, err
	}
	defer done()
	n := s.state.features.userStatusAdministration
	if n == nil || n.http == nil || n.preparation == nil || admit == nil ||
		action == adminUserBanAction && !n.http.ban || action == adminUserUnbanAction && !n.http.unban ||
		action == userSuspendAction && !n.http.suspend || action == userRestoreAction && !n.http.restore {
		return result, identity.UnavailableError{}
	}
	work, cancel := context.WithTimeout(request, n.status.Query.MaximumDuration)
	defer cancel()
	if n.status.Query.ValidateCanonicalUserID(work, input.UserID) != nil {
		return result, identity.InvalidInputError{Field: "user_id"}
	}
	req := AdminUserStatusRequest{TenantID: input.TenantID, Bearer: input.Bearer, CSRF: input.CSRF, Key: input.Key,
		UserID: input.UserID, Reason: input.Reason, ExpiresAt: input.ExpiresAt}
	observed, actor, err := n.authenticate(work, req)
	if err != nil {
		return result, err
	}
	work, expire := context.WithTimeout(work, observed.ValidUntil().Sub(n.clock.Now()))
	defer expire()
	scope := n.actorScope(action, req, actor)
	if err := n.authorizeTarget(work, scope); err != nil {
		return result, err
	}
	if err := checkAdminStatusFreshness(observed, n.clock.Now()); err != nil {
		return result, err
	}
	if err := admit(work, actor); err != nil {
		return result, err
	}
	if err := checkAdminStatusFreshness(observed, n.clock.Now()); err != nil {
		return result, err
	}
	prepared, err := n.preparation.ResolveAdminStatusKey(work, req.Key, kernel.AdminStatusKeyRequest{
		UserID: req.UserID, ExpectedVersion: input.ExpectedVersion, Reason: req.Reason, ExpiresAt: req.ExpiresAt,
	}, scope)
	if err != nil {
		var unknown identity.UnknownCommitError
		if errors.As(err, &unknown) && unknown.CommandID != "" {
			result.CommandID, result.CommitOutcome = unknown.CommandID, identity.CommitOutcomeUnknown
		}
		return result, err
	}
	if err := checkAdminStatusFreshness(observed, n.clock.Now()); err != nil {
		return result, err
	}
	req.ExpectedVersion, req.ExpectedAuthorityVersion = prepared.ExpectedVersion, prepared.ExpectedAuthorityVersion
	return n.executeStatus(work, action, req, prepared.CommandID, scope)
}

// UpdateUserWithAdmission applies one keyed administrative field update. The
// same authenticated administrator, exact target authorization, quota and
// request-key mapping precede the native versioned update.
func (s httpUserStatusOwner) UpdateUserWithAdmission(ctx context.Context, input sessionhttp.AdminUserUpdateInput, admit func(context.Context, identity.UserID) error) (result identity.UserUpdateAdminResult, err error) {
	defer func() {
		if recover() != nil {
			result, err = identity.UserUpdateAdminResult{}, identity.UnavailableError{}
		}
	}()
	request, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return result, err
	}
	defer done()
	n := s.state.features.userStatusAdministration
	if n == nil || n.http == nil || !n.http.updateAdmin || n.update == nil || admit == nil {
		return result, identity.UnavailableError{}
	}
	work, cancel := context.WithTimeout(request, n.status.Query.MaximumDuration)
	defer cancel()
	if n.status.Query.ValidateCanonicalUserID(work, input.UserID) != nil || input.Key == (identity.IdempotencyKey{}) {
		return result, identity.InvalidInputError{Field: "user_id"}
	}
	req := AdminUserStatusRequest{TenantID: input.TenantID, Bearer: input.Bearer, CSRF: input.CSRF, Key: input.Key, UserID: input.UserID}
	observed, actor, err := n.authenticate(work, req)
	if err != nil {
		return result, err
	}
	work, expire := context.WithTimeout(work, observed.ValidUntil().Sub(n.clock.Now()))
	defer expire()
	scope := n.actorScope(userUpdateAdminAction, req, actor)
	if err := n.authorizeTarget(work, scope); err != nil {
		return result, err
	}
	if err := checkAdminStatusFreshness(observed, n.clock.Now()); err != nil {
		return result, err
	}
	if err := admit(work, actor); err != nil {
		return result, err
	}
	intent, err := userUpdateRequestIntent(input, n.updateSet)
	if err != nil {
		return result, err
	}
	keyCaller := scope.Clone()
	keyCaller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(userUpdateAdminAction)}
	key, err := n.updateKeys.ResolveRequestKey(work, kernel.RequestKeyScope{
		TenantID: req.TenantID, ActorID: identity.ActorID(actor), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: userUpdateAdminAction,
	}, input.Key, intent, keyCaller)
	if err != nil {
		var unknown identity.UnknownCommitError
		if errors.As(err, &unknown) && unknown.CommandID != "" {
			result.CommandID, result.CommitOutcome = unknown.CommandID, identity.CommitOutcomeUnknown
		}
		return result, err
	}
	if err := checkAdminStatusFreshness(observed, n.clock.Now()); err != nil {
		return result, err
	}
	// The mapping fixes the command; a retry repeats the same native command
	// and observes its original receipt rather than writing again.
	return n.update.UserUpdateAdmin(work, identity.UserUpdateAdminRequest{
		CommandID: key.CommandID, TenantID: req.TenantID, UserID: req.UserID, ExpectedVersion: input.ExpectedVersion,
		SchemaVersion: n.updateSet.Version, Fields: input.Fields, ActorScope: scope,
	})
}

// userUpdateRequestIntent binds the target, expected version, schema and the
// exact ordered field values; a changed body under the same key conflicts.
func userUpdateRequestIntent(input sessionhttp.AdminUserUpdateInput, schema identity.AttributeSchema) (identity.RequestIntent, error) {
	values, err := json.Marshal(input.Fields)
	if err != nil {
		return identity.RequestIntent{}, identity.InvalidInputError{Field: "update_fields"}
	}
	digest := sha256.Sum256(values)
	clear(values)
	return identity.NewRequestIntent([]identity.FeatureField{
		{Name: "update.tenant", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(input.TenantID)}},
		{Name: "update.target", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(input.UserID)}},
		{Name: "update.expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: input.ExpectedVersion}},
		{Name: "update.schema", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: schema.ID}},
		{Name: "update.schema-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(schema.Version)}},
		{Name: "update.fields", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
	})
}

// CreateUserWithAdmission creates one keyed user. The authenticated
// administrator, quota and request-key mapping precede ID derivation; the
// derived target is authorized before the native creation.
func (s httpUserStatusOwner) CreateUserWithAdmission(ctx context.Context, input sessionhttp.AdminUserCreateInput, admit func(context.Context, identity.UserID) error) (result identity.UserCreateResult, err error) {
	defer func() {
		if recover() != nil {
			result, err = identity.UserCreateResult{}, identity.UnavailableError{}
		}
	}()
	request, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return result, err
	}
	defer done()
	n := s.state.features.userStatusAdministration
	if n == nil || n.http == nil || !n.http.create || n.create == nil || admit == nil {
		return result, identity.UnavailableError{}
	}
	work, cancel := context.WithTimeout(request, n.status.Query.MaximumDuration)
	defer cancel()
	if input.Key == (identity.IdempotencyKey{}) {
		return result, identity.InvalidInputError{Field: "creation_request"}
	}
	req := AdminUserStatusRequest{TenantID: input.TenantID, Bearer: input.Bearer, CSRF: input.CSRF, Key: input.Key}
	observed, actor, err := n.authenticate(work, req)
	if err != nil {
		return result, err
	}
	if input.SchemaVersion != n.createSet.Version {
		return result, identity.InvalidInputError{Field: "creation_request"}
	}
	work, expire := context.WithTimeout(work, observed.ValidUntil().Sub(n.clock.Now()))
	defer expire()
	if err := admit(work, actor); err != nil {
		return result, err
	}
	intent, err := userCreateRequestIntent(input, n.createSet)
	if err != nil {
		return result, err
	}
	keyCaller := n.actorScope(userCreateAction, req, actor)
	keyCaller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(userCreateAction)}
	key, err := n.createKeys.ResolveRequestKey(work, kernel.RequestKeyScope{
		TenantID: req.TenantID, ActorID: identity.ActorID(actor), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: userCreateAction,
	}, input.Key, intent, keyCaller)
	if err != nil {
		var unknown identity.UnknownCommitError
		if errors.As(err, &unknown) && unknown.CommandID != "" {
			result.CommandID, result.CommitOutcome = unknown.CommandID, identity.CommitOutcomeUnknown
		}
		return result, err
	}
	req.UserID, err = deriveCreatedUserID(n.createKey, req.TenantID, key.CommandID)
	if err != nil {
		return result, err
	}
	scope := n.actorScope(userCreateAction, req, actor)
	if err := n.authorizeTarget(work, scope); err != nil {
		return result, err
	}
	if err := checkAdminStatusFreshness(observed, n.clock.Now()); err != nil {
		return result, err
	}
	// The mapping fixes the command and therefore the derived user; a retry
	// observes the original receipt rather than writing again.
	return n.create.UserCreate(work, identity.UserCreateRequest{
		CommandID: key.CommandID, TenantID: req.TenantID, UserID: req.UserID,
		SchemaVersion: input.SchemaVersion, Fields: input.Fields, ActorScope: scope,
	})
}

// deriveCreatedUserID returns the canonical 16-byte ID
// HMAC-SHA256(key, "identity.user.create/v1" || tenant || CommandID)[:16].
// The CommandID mapping is immutable, so a retry derives the same ID.
func deriveCreatedUserID(key [32]byte, tenant identity.TenantID, command identity.CommandID) (identity.UserID, error) {
	var message []byte
	for _, part := range []string{"identity.user.create/v1", string(tenant), string(command)} {
		message = binary.BigEndian.AppendUint32(message, uint32(len(part))) // #nosec G115 -- the parts are a constant, a tenant of at most 128 bytes and a command ID.
		message = append(message, part...)
	}
	mac := hmac.New(sha256.New, key[:])
	if _, err := mac.Write(message); err != nil {
		return "", identity.UnavailableError{}
	}
	sum := mac.Sum(nil)
	id, err := identity.ParseSubjectID(base64.RawURLEncoding.EncodeToString(sum[:16]))
	if err != nil {
		return "", identity.UnavailableError{}
	}
	return identity.UserID(id), nil
}

// userCreateRequestIntent binds the tenant, schema and exact ordered field
// values; a changed body under the same key conflicts.
func userCreateRequestIntent(input sessionhttp.AdminUserCreateInput, schema identity.AttributeSchema) (identity.RequestIntent, error) {
	values, err := json.Marshal(input.Fields)
	if err != nil {
		return identity.RequestIntent{}, identity.InvalidInputError{Field: "creation_fields"}
	}
	digest := sha256.Sum256(values)
	clear(values)
	return identity.NewRequestIntent([]identity.FeatureField{
		{Name: "create.tenant", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(input.TenantID)}},
		{Name: "create.schema", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: schema.ID}},
		{Name: "create.schema-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(schema.Version)}},
		{Name: "create.fields", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
	})
}

// GetUserWithAdmission reads one user for the authenticated administrator.
// An unknown user, a user outside the mapped tenant and a refused target all
// return identity.ErrUserAbsent.
func (s httpUserStatusOwner) GetUserWithAdmission(ctx context.Context, input sessionhttp.AdminUserGetInput, admit func(context.Context, identity.UserID) error) (result identity.UserGetResult, err error) {
	defer func() {
		if recover() != nil {
			result, err = identity.UserGetResult{}, identity.UnavailableError{}
		}
	}()
	n, work, actor, done, err := s.enterRead(ctx, input.TenantID, input.Bearer, admit, func(h *userStatusHTTPState) bool { return h.get })
	if err != nil {
		return result, err
	}
	defer done()
	scope := n.actorScope(userGetAction, AdminUserStatusRequest{TenantID: input.TenantID, UserID: input.UserID}, actor)
	result, err = n.directory.UserGet(work, identity.UserGetRequest{TenantID: input.TenantID, UserID: input.UserID, Context: scope})
	var forbidden identity.ForbiddenError
	if errors.As(err, &forbidden) {
		return identity.UserGetResult{}, identity.ErrUserAbsent
	}
	return result, err
}

// ListUsersWithAdmission reads one page of the mapped tenant's directory for
// the authenticated administrator; refused users are omitted natively.
func (s httpUserStatusOwner) ListUsersWithAdmission(ctx context.Context, input sessionhttp.AdminUserListInput, admit func(context.Context, identity.UserID) error) (result identity.UserListResult, err error) {
	defer func() {
		if recover() != nil {
			result, err = identity.UserListResult{}, identity.UnavailableError{}
		}
	}()
	n, work, actor, done, err := s.enterRead(ctx, input.TenantID, input.Bearer, admit, func(h *userStatusHTTPState) bool { return h.list })
	if err != nil {
		return result, err
	}
	defer done()
	scope := n.actorScope(userListAction, AdminUserStatusRequest{TenantID: input.TenantID}, actor)
	scope.Request.Resource = authorization.Resource{Type: "identity.user.collection", ID: authorization.ResourceID(input.TenantID)}
	return n.directory.UserList(work, identity.UserListRequest{TenantID: input.TenantID, Filters: input.Filters, Cursor: input.Cursor, Limit: input.Limit, Context: scope})
}

// enterRead authenticates the fresh original administrator cookie without a
// synchronizer, then charges the shared quota once before any directory read.
func (s httpUserStatusOwner) enterRead(ctx context.Context, tenant identity.TenantID, bearer authentication.BearerCredential, admit func(context.Context, identity.UserID) error, selected func(*userStatusHTTPState) bool) (*userStatusAdministrationState, context.Context, identity.UserID, func(), error) {
	request, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return nil, nil, "", nil, err
	}
	fail := func(err error) (*userStatusAdministrationState, context.Context, identity.UserID, func(), error) {
		done()
		return nil, nil, "", nil, err
	}
	n := s.state.features.userStatusAdministration
	if n == nil || n.http == nil || !selected(n.http) || n.directory == nil || admit == nil {
		return fail(identity.UnavailableError{})
	}
	work, cancel := context.WithTimeout(request, n.status.Query.MaximumDuration)
	observed, spec, err := observeAdminPasswordTOTPCookie(work, n.sessions, n.clock, tenant, bearer)
	if err != nil {
		cancel()
		return fail(err)
	}
	work, expire := context.WithTimeout(work, observed.ValidUntil().Sub(n.clock.Now()))
	release := func() { expire(); cancel(); done() }
	if err := admit(work, spec.UserID); err != nil {
		release()
		return nil, nil, "", nil, err
	}
	return n, work, spec.UserID, release, nil
}
