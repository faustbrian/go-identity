package reference

import (
	"context"
	"slices"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// UserAnonymizationOAuthServerConfig selects the oauth-server and
// oauth-server/oidc anonymization consumers: their signed evidence keys and
// batch size. It is required whenever the graph composes an OAuth server
// schema, a retained user API-key exchange history included. Both consumers
// sweep every composed OAuth server schema and keep one checkpoint in the
// first of them, in a fixed order.
//
// Operator rule: keep the composed OAuth server schemas unchanged while any
// user anonymization cascade is pending. A consumer fixes whether the user
// had rows at its first pass, so a schema added or removed mid-cascade is
// either never swept or misreported; and a changed first schema moves the
// checkpoint home.
type UserAnonymizationOAuthServerConfig struct {
	CurrentKeyVersion uint32
	RetainedKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	// BatchSize bounds the rows one Contribute call erases, 1..1024.
	BatchSize uint16
}

// userAnonymizationOAuthServerState is the composed pair of consumers, their
// owner applications and the storage their indexes cover.
type userAnonymizationOAuthServerState struct {
	sweep        []string
	batch        int
	contributors map[string]*oauthpg.UserAnonymizeContributor
	applications map[string]*kernel.UserAnonymizeOAuthServerApplication
	deviceSchema string
}

// UserAnonymizationOAuthServerWorker borrows the initialized primary graph. It
// owns no background work and does not settle the account.
type UserAnonymizationOAuthServerWorker struct{ service UserAnonymizationService }

// UserAnonymizationOAuthServer returns the selected Go worker. It cannot run
// until the graph's startup has succeeded.
func (f FeatureSet) UserAnonymizationOAuthServer() (*UserAnonymizationOAuthServerWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	s := f.state.features
	if f.state.closed || s == nil || !s.composed || s.userAnonymization == nil || s.userAnonymization.oauthServer == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationOAuthServerWorker{service: UserAnonymizationService(f)}, nil
}

// Contribute runs one bounded erasure batch of consumer, "oauth-server" or
// "oauth-server/oidc", across every composed OAuth server schema. Repeat
// while the result is pending and not held; the final batch records the
// consumer's sole acknowledgement.
func (w *UserAnonymizationOAuthServerWorker) Contribute(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, consumer string) (oauthpg.UserAnonymizeResult, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return oauthpg.UserAnonymizeResult{}, err
	}
	defer done()
	contributor := state.contributors[consumer]
	if contributor == nil {
		return oauthpg.UserAnonymizeResult{}, identity.InvalidInputError{Field: "reference_user_anonymization_oauth_server_consumer"}
	}
	return contributor.Contribute(call, scope, state.batch)
}

// AcknowledgementStatus authenticates the consumer's original acknowledgement
// without erasing anything.
func (w *UserAnonymizationOAuthServerWorker) AcknowledgementStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, consumer string) (identity.LifecycleAcknowledgementV1, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	defer done()
	contributor := state.contributors[consumer]
	if contributor == nil {
		return identity.LifecycleAcknowledgementV1{}, identity.InvalidInputError{Field: "reference_user_anonymization_oauth_server_consumer"}
	}
	return contributor.Status(call, scope)
}

// ApplyToOwner records the consumer's original acknowledgement with the
// identity owner. It neither erases more nor finalizes the account.
func (w *UserAnonymizationOAuthServerWorker) ApplyToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, consumer string) (kernel.AppliedUserAnonymizeOAuthServer, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeOAuthServer{}, err
	}
	defer done()
	application := state.applications[consumer]
	if application == nil {
		return kernel.AppliedUserAnonymizeOAuthServer{}, identity.InvalidInputError{Field: "reference_user_anonymization_oauth_server_consumer"}
	}
	return userAnonymizationOwnerApplication(application.Apply(call, scope))
}

// ApplicationStatus returns the owner's original application of the consumer.
func (w *UserAnonymizationOAuthServerWorker) ApplicationStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, consumer string) (kernel.AppliedUserAnonymizeOAuthServer, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeOAuthServer{}, err
	}
	defer done()
	application := state.applications[consumer]
	if application == nil {
		return kernel.AppliedUserAnonymizeOAuthServer{}, identity.InvalidInputError{Field: "reference_user_anonymization_oauth_server_consumer"}
	}
	return userAnonymizationOwnerApplication(application.Status(call, scope))
}

func (w *UserAnonymizationOAuthServerWorker) enter(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *userAnonymizationOAuthServerState, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.oauthServer == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state.oauthServer, nil
}

// userAnonymizationOAuthServerSchemas lists every composed OAuth server
// schema in a fixed order: the organization deletion order, then a retained
// user API-key exchange history. The first holds the checkpoint.
func userAnonymizationOAuthServerSchemas(c StoreConfiguration, profiles referenceWorkflowProfiles) []string {
	out := organizationDeletionOAuthSchemas(c, profiles)
	if retained := c.RetainOAuthUserAPIKeyExchangeHistorySchema; retained != "" && !slices.Contains(out, retained) {
		out = append(out, retained)
	}
	return out
}

// attachUserAnonymizationOAuthServer composes both OAuth server consumers over
// every composed OAuth server schema. A composed schema without the consumer
// configuration, or the configuration without a schema, is refused.
func attachUserAnonymizationOAuthServer(c StoreConfiguration, d ReferenceDependencies, profiles referenceWorkflowProfiles, n *userAnonymizationState) error {
	if n == nil || c.UserAnonymization == nil {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_user_anonymization_oauth_server"}
	sweep := userAnonymizationOAuthServerSchemas(c, profiles)
	a := c.UserAnonymization.OAuthServer
	if (len(sweep) != 0) != (a != nil) {
		return invalid
	}
	if a == nil {
		return nil
	}
	if a.BatchSize < 1 || a.BatchSize > 1024 || c.PasswordVerification == nil {
		return invalid
	}
	// The consumers share the identity coordinator's bound, as the API-key
	// consumer does; each call stays within the contributor's 5s maximum.
	maximum := min(c.PasswordVerification.Native.Coordinator.MaximumDuration, 5*time.Second)
	// A migration ledger namespace holds at most 46 bytes; refuse a schema
	// whose longest history name would not fit rather than truncate it.
	for _, schema := range append(slices.Clone(sweep), deviceSchemaOf(c)) {
		if len(UserAnonymizationOAuthServerMigrationNamespace+"_hint_"+schema) > userAnonymizationOAuthServerNamespaceLimit {
			return invalid
		}
	}
	u := c.UserAnonymization
	state := &userAnonymizationOAuthServerState{sweep: sweep, batch: int(a.BatchSize),
		contributors: map[string]*oauthpg.UserAnonymizeContributor{}, applications: map[string]*kernel.UserAnonymizeOAuthServerApplication{}}
	state.deviceSchema = deviceSchemaOf(c)
	for _, consumer := range []string{oauthpg.UserAnonymizeOAuthServerConsumerID, oauthpg.UserAnonymizeOIDCConsumerID} {
		contributor, err := oauthpg.NewUserAnonymizeContributor(d.PostgreSQL, oauthpg.UserAnonymizeConfig{
			Schema: sweep[0], RetainedSchemas: sweep[1:], Consumer: consumer, MaximumDuration: maximum,
			ConsumerContract: u.ConsumerContracts[consumer], RetentionPolicyVersion: u.RetentionPolicyVersion,
			CurrentKeyVersion: a.CurrentKeyVersion, RetainedKeys: a.RetainedKeys,
		})
		if err != nil {
			return invalid
		}
		application, err := kernel.NewUserAnonymizeOAuthServerApplication(d.PostgreSQL, kernel.UserAnonymizeOAuthServerApplicationConfig{
			Consumer: consumer, ConsumerContract: u.ConsumerContracts[consumer], RetentionPolicyVersion: u.RetentionPolicyVersion, MaximumDuration: maximum, Completion: contributor,
		})
		if err != nil {
			return invalid
		}
		state.contributors[consumer], state.applications[consumer] = contributor, application
	}
	n.oauthServer = state
	return nil
}

// UserAnonymizationOAuthServerMigrationNamespace prefixes the native-only
// histories of the OAuth server anonymization consumers: the checkpoint in
// the first composed schema and the read indexes of installed device,
// pairwise and logout storage, one history per schema and purpose, named
// prefix_purpose_schema with purpose ckpt, dev, pw or hint.
const UserAnonymizationOAuthServerMigrationNamespace = "oauth_anon"

// UserAnonymizationOAuthServerMigration is one native-only history: apply
// Source with the native runner under Namespace after the Reference histories
// and before readiness. Index histories run outside any transaction.
type UserAnonymizationOAuthServerMigration struct {
	Namespace string
	Source    migrations.Source
	// schema and tables are the history's readiness guard.
	schema string
	tables []string
}

// UserAnonymizationOAuthServerMigrationSources returns the native-only OAuth
// server anonymization histories when the consumers are selected.
func (s StoreSet) UserAnonymizationOAuthServerMigrationSources() ([]UserAnonymizationOAuthServerMigration, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.userAnonymization == nil || f.userAnonymization.oauthServer == nil {
		return nil, identity.UnavailableError{}
	}
	return f.userAnonymization.oauthServer.migrations(f.oauthConfidentialOIDC), nil
}

func (o *userAnonymizationOAuthServerState) migrations(oidc *oauthConfidentialOIDCState) []UserAnonymizationOAuthServerMigration {
	home := o.sweep[0]
	out := []UserAnonymizationOAuthServerMigration{{Namespace: UserAnonymizationOAuthServerMigrationNamespace + "_ckpt_" + home,
		Source: oauthpg.UserAnonymizeMigrationSource{Schema: home, Version: 1}, schema: home, tables: []string{"user_anonymizations"}}}
	if o.deviceSchema != "" {
		out = append(out, UserAnonymizationOAuthServerMigration{Namespace: UserAnonymizationOAuthServerMigrationNamespace + "_dev_" + o.deviceSchema,
			Source: oauthpg.UserAnonymizeDeviceIndexMigrationSource{Schema: o.deviceSchema, IssuanceVersion: 1, GrantVersion: 2}, schema: o.deviceSchema,
			tables: []string{"devices_issuance_user", "devices_grant_user"}})
	}
	if oidc != nil && oidc.pairwise != nil {
		out = append(out, UserAnonymizationOAuthServerMigration{Namespace: UserAnonymizationOAuthServerMigrationNamespace + "_pw_" + oidc.schema,
			Source: oauthpg.UserAnonymizePairwiseIndexMigrationSource{Schema: oidc.schema, SubjectVersion: 1, GrantVersion: 2}, schema: oidc.schema,
			tables: []string{"subject_bindings_user", "grant_subject_bindings_user"}})
	}
	if oidc != nil && oidc.logout != nil {
		out = append(out, UserAnonymizationOAuthServerMigration{Namespace: UserAnonymizationOAuthServerMigrationNamespace + "_hint_" + oidc.schema,
			Source: oauthpg.UserAnonymizeHintIndexMigrationSource{Schema: oidc.schema, Version: 1}, schema: oidc.schema,
			tables: []string{"issued_id_token_hints_grant"}})
	}
	return out
}

func (s StoreSet) oauthServerUserAnonymizationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	n := s.state.features.userAnonymization
	if n == nil || n.oauthServer == nil {
		return catalog, nil
	}
	for _, m := range n.oauthServer.migrations(s.state.features.oauthConfidentialOIDC) {
		steps, err := m.Source.Load(ctx)
		if err != nil {
			return nil, err
		}
		owners := map[migrations.Version]ModuleID{}
		guards := make([]migrationGuard, 0, len(steps))
		for i, step := range steps {
			owners[step.Version()] = "oauth-server/postgres"
			guards = append(guards, migrationGuard{version: step.Version(), schema: m.schema, tables: m.tables[i : i+1]})
		}
		catalog = append(catalog, migrationHistory{namespace: m.Namespace, history: steps, owners: owners, nativeOnly: true, nativeAfterReference: true, guards: guards})
	}
	return catalog, nil
}

// userAnonymizationOAuthServerNamespaceLimit is the longest migration ledger
// namespace the native PostgreSQL backend accepts.
const userAnonymizationOAuthServerNamespaceLimit = 46

func deviceSchemaOf(c StoreConfiguration) string {
	if p := c.OAuthDevice; p != nil {
		return p.Schema
	}
	return ""
}
