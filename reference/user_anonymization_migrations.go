package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	passkeypg "github.com/faustbrian/go-passkey/postgres"
)

// UserAnonymizationPasskeyMigrationNamespace is the stable ledger namespace
// for the required nontransactional passkey index.
const UserAnonymizationPasskeyMigrationNamespace = "identity_passkey_user_anonymization"

const userAnonymizationPasskeyMigrationVersion = 4

// The owner-application chain. Every installation that composes any owner
// application selects all five histories in this order; the all-consumer
// widening must stay last.
const (
	userAnonymizationApplicationsNamespace      = "identity_user_anonymization_applications"
	userAnonymizationCacheApplicationNamespace  = "identity_user_anonymization_cache_application"
	userAnonymizationLocaleApplicationNamespace = "identity_user_anonymization_locale_application"
	userAnonymizationMFAApplicationNamespace    = "identity_user_anonymization_mfa_application"
	userAnonymizationConsumerOwnersNamespace    = "identity_user_anonymization_consumer_owners"
)

// ownerApplicationsComposed reports whether this composition records any
// consumer's owner application. A consumer lane that composes an owner
// application adds its own field here and nothing else: the shared chain,
// the readiness check and the order refusal follow from this predicate.
func (n *userAnonymizationState) ownerApplicationsComposed() bool {
	cache := n.sessionCacheCleanup
	return n.pendingStatus || n.sessionApplication != nil || cache != nil && cache.applyToOwner ||
		n.localeOwnerApplicationHistory || n.localeApplication != nil || n.impersonationApplication != nil || n.auditApplication != nil || n.oauthApplication != nil || n.oneTapApplication != nil || n.webauthnApplication != nil || n.oauthProxy != nil || n.ssoApplication != nil || n.apiKeyApplication != nil || n.authorizationApplication != nil || n.oauthServer != nil || n.capability != nil || n.emailApplication ||
		n.phoneApplication || n.mfaCompletion != nil || n.passwordCompletion != nil || n.passkeyApplication != nil || n.deliveryCompletion != nil || n.settlementComposed
}

// requireLaneOwnerApplications refuses a composition whose shared owner chain
// omits the identity/email or identity/phone application. Settlement needs
// every frozen consumer's owner application, so such a cascade could never
// close. composeUserAnonymization implies both whenever the chain is composed,
// so this is unreachable today; it is a regression guard that fails
// composition if a later edit breaks that implication. The identity/password
// application needs its own evidence keys and staged cutovers, so it stays
// opt-in: without it settlement stays pending and readiness reports
// password_owner_application_missing.
func (n *userAnonymizationState) requireLaneOwnerApplications() error {
	if !n.ownerApplicationsComposed() {
		return nil
	}
	if !n.emailApplication {
		return identity.InvalidInputError{Field: "reference_user_anonymization_email_owner_application"}
	}
	if !n.phoneApplication {
		return identity.InvalidInputError{Field: "reference_user_anonymization_phone_owner_application"}
	}
	return nil
}

// requireUserAnonymizationOwnerChainOrder refuses a catalog where any
// per-consumer application history follows the all-consumer widening: each
// such source would narrow the allowance back to its own short list.
func requireUserAnonymizationOwnerChainOrder(catalog []migrationHistory) error {
	widened := false
	for _, h := range catalog {
		switch h.namespace {
		case userAnonymizationConsumerOwnersNamespace:
			widened = true
		case userAnonymizationCacheApplicationNamespace, userAnonymizationLocaleApplicationNamespace, userAnonymizationMFAApplicationNamespace:
			if widened {
				return identity.ConflictError{}
			}
		}
	}
	return nil
}

func userAnonymizationPasskeyMigrationSource() migrations.Source {
	return passkeypg.UserAnonymizeAuthorityMigrationSource{Version: userAnonymizationPasskeyMigrationVersion}
}

// passkeyAnonymizationMigrationSource is the native passkey anonymization
// history: the authority index, then, with the passkey consumer selected,
// its checkpoint and concurrent subject indexes in the same ledger.
type passkeyAnonymizationMigrationSource struct{ consumer, signup bool }

func (p passkeyAnonymizationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	steps, err := userAnonymizationPasskeyMigrationSource().Load(ctx)
	if err != nil || !p.consumer {
		return steps, err
	}
	consumer := passkeypg.UserAnonymizeMigrationSource{CheckpointVersion: userAnonymizationPasskeyMigrationVersion + 1,
		EnrollmentSubjectVersion: userAnonymizationPasskeyMigrationVersion + 2, SigninSubjectVersion: userAnonymizationPasskeyMigrationVersion + 3}
	if p.signup {
		consumer.SignupSubjectVersion = userAnonymizationPasskeyMigrationVersion + 4
	}
	more, err := consumer.Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(steps, more...), nil
}

// UserAnonymizationPasskeyMigrationSource exposes the native Passkey index,
// and with UserAnonymization.Passkey the passkey consumer's checkpoint and
// subject indexes, after explicit feature selection. Apply Reference's transactional plan first,
// then use the native PostgreSQL migrations runner in the published namespace.
// The concurrent index must not be added to a transactional command batch.
func (s StoreSet) UserAnonymizationPasskeyMigrationSource() (migrations.Source, error) {
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.state.closed || s.state.features == nil || s.state.features.userAnonymization == nil {
		return nil, identity.UnavailableError{}
	}
	n := s.state.features.userAnonymization
	return passkeyAnonymizationMigrationSource{consumer: n.passkey != nil, signup: n.passkeySignup}, nil
}

func (s StoreSet) requireUserAnonymizationMigrations(ctx context.Context) error {
	modules := []ModuleID{"identity/postgres", "identity/password/postgres", "passkey/postgres"}
	n := s.state.features.userAnonymization
	if n.members != nil || n.lastLogin != nil || n.updateSnapshots != nil || n.rotationSnapshots != nil || n.organizationSelections != nil || n.ssoRecoverySessions != nil || n.ssoPreAuth != nil || n.sessionCacheCleanup != nil || n.mfaOTPInputCleanup != nil {
		modules = append(modules, "identity/session/postgres")
	}
	if n.localePreferences != nil {
		modules = append(modules, "identity/i18n")
	}
	if n.impersonationReasons != nil {
		modules = append(modules, "identity/impersonation/postgres")
	}
	if n.queuedDelivery != nil {
		modules = append(modules, "identity/delivery/postgres")
	}
	if n.resetOriginHistorySelected() || n.magicLinkDeliveryEnabled || n.capability != nil {
		modules = append(modules, "capability/postgres/identity")
	}
	if n.mfaContinuationScopeHistory || n.mfaMaterialCleanupHistory || n.trustedDeviceOutputCleanup != nil || n.totpStepUpOutputCleanup != nil {
		modules = append(modules, "identity/mfa/postgres")
	}
	// The OAuth server consumers' checkpoint and index histories are
	// native-only oauth-server/postgres histories; serve only once applied.
	if n.oauthServer != nil {
		modules = append(modules, "oauth-server/postgres")
	}
	// The identity/risk checkpoint is a risk/postgres history.
	if n.risk != nil {
		modules = append(modules, "identity/risk/postgres")
	}
	checked, err := s.ReferenceMigrationCheck(ctx, ReferenceMigrationCheckRequest{Modules: modules})
	if err != nil {
		return err
	}
	if len(checked.Statuses) != len(modules) {
		return identity.UnavailableError{}
	}
	for _, status := range checked.Statuses {
		if status.Compatibility != MigrationCompatible {
			return identity.UnavailableError{}
		}
	}
	if n.members != nil {
		// An applied ledger proves history, not that the physical index still
		// exists. Use the same native check that guards the bounded sweep.
		if err := n.members.CheckReady(ctx); err != nil {
			return err
		}
	}
	if n.lastLogin != nil {
		guard := migrationGuard{schema: s.state.features.session.lastLoginHistorySchema, tables: []string{"last_login_methods"}}
		present, err := guard.exists(ctx, s.state)
		if err != nil {
			return checkFailure(ctx, err)
		}
		if !present {
			return identity.UnavailableError{}
		}
	}
	if n.updateSnapshots != nil {
		if err := n.updateSnapshots.CheckReady(ctx); err != nil {
			return err
		}
	}
	if n.rotationSnapshots != nil {
		if err := n.rotationSnapshots.CheckReady(ctx); err != nil {
			return err
		}
	}
	if n.organizationSelections != nil {
		if err := n.organizationSelections.CheckReady(ctx); err != nil {
			return err
		}
	}
	if n.ssoRecoverySessions != nil {
		if err := n.ssoRecoverySessions.CheckReady(ctx); err != nil {
			return err
		}
	}
	if n.ssoPreAuth != nil {
		if err := n.ssoPreAuth.CheckReady(ctx); err != nil {
			return err
		}
	}
	if n.passkey != nil {
		// Refuses a Signup selection that disagrees with the installed
		// signup context table, so signup residue cannot be skipped.
		if err := n.passkey.Ready(ctx); err != nil {
			return err
		}
	}
	if n.sessionCompletion != nil {
		present, err := sessionCompletionStorageGuard(n.sessionCompletionSchema).exists(ctx, s.state)
		if err != nil {
			return checkFailure(ctx, err)
		}
		if !present {
			return identity.UnavailableError{}
		}
	}
	if n.ownerApplicationsComposed() {
		present, err := sessionApplicationStorageGuard().exists(ctx, s.state)
		if err != nil {
			return checkFailure(ctx, err)
		}
		if !present {
			return identity.UnavailableError{}
		}
	}
	if err := s.requireUserAnonymizationSettlementStorage(ctx); err != nil {
		return err
	}
	if err := s.requireLaneOwnerStorage(ctx, n); err != nil {
		return err
	}
	if cache := n.sessionCacheCleanup; cache != nil {
		present, err := sessionCacheInvalidationStorageGuard(cache.repository.Schema).exists(ctx, s.state)
		if err != nil {
			return checkFailure(ctx, err)
		}
		if !present {
			return identity.UnavailableError{}
		}
		if err := cache.targets.CheckReady(ctx); err != nil {
			return err
		}
		if cache.signing != nil {
			present, err := sessionCacheAcknowledgementStorageGuard(cache.repository.Schema).exists(ctx, s.state)
			if err != nil {
				return checkFailure(ctx, err)
			}
			if !present {
				return identity.UnavailableError{}
			}
		}
	}
	if n.ownerApplicationsComposed() {
		if err := kernel.RequireUserAnonymizeConsumerOwners(ctx, s.state.pool); err != nil {
			return err
		}
	}
	if n.eraseAbortedPreparations {
		if err := kernel.RequireAbortedPasswordPreparationErasure(ctx, s.state.pool); err != nil {
			return err
		}
	}
	if n.eraseExpiredRequestInputs {
		if err := kernel.RequireRequestKeyExpiryInputErasure(ctx, s.state.pool); err != nil {
			return err
		}
	}
	if n.localePreferences != nil {
		if err := s.requireUserAnonymizationLocalePreferenceStorage(ctx); err != nil {
			return err
		}
	}
	if n.impersonationReasons != nil {
		if err := n.impersonationReasons.CheckSchema(ctx); err != nil {
			return identity.UnavailableError{}
		}
	}
	if n.audit != nil {
		if err := s.requireUserAnonymizationAuditPrivileges(ctx); err != nil {
			return err
		}
	}
	if n.authorization != nil {
		// The acknowledgements and both concurrent indexes are native-only.
		if err := kernel.RequireUserAnonymizeAuthorizationStorage(ctx, s.state.pool, s.state.features.adminAuthorization != nil); err != nil {
			return err
		}
	}
	if n.apiKey != nil {
		// The acknowledgements and the per-key evidence index are native-only.
		if err := n.apiKey.CheckSchema(ctx); err != nil {
			return identity.UnavailableError{}
		}
	}
	if n.queuedDelivery != nil {
		if err := s.requireUserAnonymizationQueuedDeliveryStorage(ctx); err != nil {
			return err
		}
	}
	if n.expiredDeliveryEnabled {
		if err := s.requireUserAnonymizationExpiredDeliveryStorage(ctx); err != nil {
			return err
		}
	}
	if n.resetOriginHistorySelected() {
		if err := s.requireUserAnonymizationResetDeliveryStorage(ctx); err != nil {
			return err
		}
	}
	if n.magicLinkDeliveryEnabled {
		if err := s.requireUserAnonymizationMagicLinkDeliveryStorage(ctx); err != nil {
			return err
		}
	}
	if n.passwordChangeOutputHistory || n.passwordChangeInputHistory {
		if err := s.requireUserAnonymizationPasswordChangeOriginStorage(ctx); err != nil {
			return err
		}
	}
	if n.passwordChangeInputHistory || n.signupInputHistory || n.passwordChangeUnclaimedHistory || n.passwordChangeInputObservationHistory {
		if err := s.requireUserAnonymizationPasswordChangeInputStorage(ctx); err != nil {
			return err
		}
	}
	if n.signupInputHistory {
		if err := s.requireUserAnonymizationSignupInputStorage(ctx); err != nil {
			return err
		}
	}
	if n.oneTap != nil {
		if err := s.requireUserAnonymizationOneTapStorage(ctx, n.oneTapSchema); err != nil {
			return err
		}
	}
	if n.passwordChangeOutputHistory || n.passwordChangeAbortedCustodyHistory || n.passwordResetOutputHistory || n.phoneResetOutputHistory || n.resetRequestOutputHistory {
		if err := s.requireUserAnonymizationPasswordChangeOutputStorage(ctx); err != nil {
			return err
		}
	}
	if n.passwordResetOutputHistory {
		if err := s.requireUserAnonymizationPasswordResetOutputStorage(ctx, false); err != nil {
			return err
		}
	}
	if n.phoneResetOutputHistory {
		if err := s.requireUserAnonymizationPasswordResetOutputStorage(ctx, true); err != nil {
			return err
		}
	}
	if n.resetRequestOutputHistory {
		if err := s.requireUserAnonymizationPasswordResetRequestOutputStorage(ctx); err != nil {
			return err
		}
	}
	if n.phoneResetRequestOutputHistory {
		if err := s.requireUserAnonymizationPhoneResetRequestOutputStorage(ctx); err != nil {
			return err
		}
	}
	if n.phoneResetRequestInputHistory {
		if err := s.requireUserAnonymizationPhoneResetRequestInputStorage(ctx); err != nil {
			return err
		}
	}
	if n.phoneResetHistoricalInputHistory {
		if err := s.requirePhoneResetHistoricalInputRetirementStorage(ctx); err != nil {
			return err
		}
	}
	if n.phoneResetModernInputHistory {
		if err := s.requirePhoneResetModernInputRetirementStorage(ctx); err != nil {
			return err
		}
	}
	if n.signupOutputHistory {
		if err := s.requireUserAnonymizationSignupOutputStorage(ctx, n.signupOutputEnabled); err != nil {
			return err
		}
	}
	if n.passwordMaterialHistory != 0 {
		if err := s.requireUserAnonymizationPasswordMaterialStorage(ctx, n.passwordMaterialHistory); err != nil {
			return err
		}
	}
	if n.passwordSigninRecordHistory != 0 {
		if err := s.requireUserAnonymizationPasswordSigninRecordStorage(ctx, n.passwordSigninRecordHistory); err != nil {
			return err
		}
	}
	if n.passwordReauthenticationRecordHistory != 0 {
		if err := s.requireUserAnonymizationPasswordReauthenticationRecordStorage(ctx, n.passwordReauthenticationRecordHistory); err != nil {
			return err
		}
	}
	if n.passwordMFAPrimaryHistory != 0 {
		if err := s.requireUserAnonymizationPasswordMFAPrimaryStorage(ctx, n.passwordMFAPrimaryHistory); err != nil {
			return err
		}
	}
	if n.mfaContinuationScopeHistory {
		if err := s.requireUserAnonymizationMFAContinuationScopeStorage(ctx); err != nil {
			return err
		}
	}
	if n.mfaMaterialCleanupHistory {
		if err := s.requireUserAnonymizationMFAMaterialStorage(ctx); err != nil {
			return err
		}
	}
	if err := s.requireUserAnonymizationMFAOutputStorage(ctx, n); err != nil {
		return err
	}
	if err := n.oauthProxy.requireAssociationStorage(ctx, s.state.pool); err != nil {
		return err
	}
	return s.requireMFAOTPInputCleanupStorage(ctx, n.mfaOTPInputCleanup)
}

func (s StoreSet) userAnonymizationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if f := s.state.features; f == nil || f.userAnonymization == nil {
		return catalog, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_user_anonymization_migrations"}
	if len(catalog) == 0 {
		return nil, invalid
	}
	base := slices.Clone(catalog[0].history)
	var passwords []migrations.Migration
	var privacy, passkey bool
	for _, h := range catalog {
		if h.namespace == "identity_privacy_archive" {
			base = append(base, h.history...)
			privacy = true
		}
		passkey = passkey || h.namespace == "identity_passkey"
		for _, step := range h.history {
			if h.owners[step.Version()] == "identity/password/postgres" {
				passwords = append(passwords, step)
			}
		}
	}
	if !privacy || !passkey || len(passwords) == 0 {
		return nil, invalid
	}
	const fence, cutoff = 3600, 3602
	guard := kernel.UserAnonymizeFenceMigrationSource{Base: fixedMigrationSource(base), Version: fence, ValidationVersion: fence + 1}
	flow, err := (kernel.UserAnonymizeCascadeMigrationSource{Base: guard, Version: cutoff}).Load(ctx)
	if err != nil {
		return nil, err
	}
	const passwordFirst = 60
	proof, err := (passwordpg.UserAnonymizeConsumptionMigrationSource{Base: fixedMigrationSource(passwords),
		AddVersion: passwordFirst, ValidateVersion: passwordFirst + 1, CutoverVersion: passwordFirst + 2}).Load(ctx)
	if err != nil {
		return nil, err
	}
	selected := s.state.features.userAnonymization
	index, err := (passkeyAnonymizationMigrationSource{consumer: selected.passkey != nil, signup: selected.passkeySignup}).Load(ctx)
	if err != nil {
		return nil, err
	}
	passkeyOwners := make(map[migrations.Version]ModuleID, len(index))
	for _, step := range index {
		passkeyOwners[step.Version()] = "passkey/postgres"
	}
	passkeyGuards := []migrationGuard{{version: userAnonymizationPasskeyMigrationVersion, schema: "identity_passkey", tables: []string{"user_handles_subject_authority"}}}
	if selected.passkey != nil {
		passkeyGuards = append(passkeyGuards, migrationGuard{version: userAnonymizationPasskeyMigrationVersion + 1, schema: "identity_passkey", tables: []string{"user_anonymizations"}})
	}
	appendOwned := func(namespace string, owner ModuleID, steps []migrations.Migration, guards ...migrationGuard) {
		h := migrationHistory{namespace: namespace, history: steps, owners: make(map[migrations.Version]ModuleID, len(steps)), guards: guards}
		for _, step := range steps {
			h.owners[step.Version()] = owner
		}
		catalog = append(catalog, h)
	}
	appendOwned("identity_user_anonymization", "identity/postgres", flow[len(base):],
		migrationGuard{version: fence, schema: "identity", constraints: []string{"users.identity_users_privacy_active_requires_idle"}},
		migrationGuard{version: cutoff, schema: "identity", tables: []string{"user_anonymize_cascades", "user_anonymize_consumers"}})
	appendOwned("identity_password_user_anonymization", "identity/password/postgres", proof[len(passwords):],
		migrationGuard{version: passwordFirst + 2, schema: "identity_password", constraints: []string{"reauthentication_records.reauthentication_consumption_complete"}, constraintValue: identity.UserAnonymizeOperation})
	// #nosec G101 -- migration history names a module owner, not a credential.
	catalog = append(catalog, migrationHistory{namespace: UserAnonymizationPasskeyMigrationNamespace,
		history: index, owners: passkeyOwners, nativeOnly: true, nativeAfterReference: true, guards: passkeyGuards})
	n := s.state.features.userAnonymization
	if n.sessionCompletion != nil {
		steps, err := n.sessionCompletionMigration(ctx)
		if err != nil {
			return nil, err
		}
		appendOwned("identity_session_anonymization_completion", "identity/session/postgres", steps, sessionCompletionStorageGuard(n.sessionCompletionSchema))
	}
	if otp := s.state.features.userAnonymizationOTP; otp != nil {
		origins, err := otp.originsMigration(ctx)
		if err != nil {
			return nil, err
		}
		appendOwned(UserAnonymizationOTPDeliveryOriginsMigrationNamespace, "identity/otp/postgres", origins, otpDeliveryOriginsStorageGuard(otp.schema))
		steps, err := otp.migration(ctx)
		if err != nil {
			return nil, err
		}
		appendOwned("identity_otp_user_anonymization_erasure", "identity/otp/postgres", steps, otpCompletionStorageGuards(otp.schema)...)
	}
	if completion := n.mfaCompletion; completion != nil {
		steps, err := completion.migration(ctx)
		if err != nil {
			return nil, err
		}
		appendOwned(UserAnonymizationMFACompletionMigrationNamespace, "identity/mfa/postgres", steps, mfaCompletionStorageGuard())
	}
	if n.deliveryCompletion != nil {
		steps, err := deliveryCompletionMigration(ctx)
		if err != nil {
			return nil, err
		}
		appendOwned(UserAnonymizationDeliveryCompletionMigrationNamespace, "identity/delivery/postgres", steps, deliveryCompletionStorageGuard())
	}
	if completion := n.passwordCompletion; completion != nil {
		steps, err := completion.migration(ctx)
		if err != nil {
			return nil, err
		}
		appendOwned(UserAnonymizationPasswordCompletionMigrationNamespace, "identity/password/postgres", steps, passwordCompletionStorageGuard())
	}
	cache := n.sessionCacheCleanup
	if n.ownerApplicationsComposed() {
		// Every installation that records any owner application carries the
		// whole chain in this fixed order, ending with the all-consumer
		// widening, so no consumer lane installs a narrowing source of its own.
		const ownerTable = "user_anonymize_consumer_applications.user_anonymize_consumer_applications_supported_owner"
		applySteps, err := (kernel.UserAnonymizeSessionApplicationMigrationSource{Version: 1}).Load(ctx)
		if err != nil {
			return nil, err
		}
		appendOwned(userAnonymizationApplicationsNamespace, "identity/postgres", applySteps, sessionApplicationStorageGuard())
		const expand, validate = 1, 2
		for _, link := range []struct {
			namespace string
			source    migrations.Source
			value     string
		}{
			{userAnonymizationCacheApplicationNamespace, kernel.UserAnonymizeCacheApplicationMigrationSource{Version: expand, ValidationVersion: validate}, ""},
			{userAnonymizationLocaleApplicationNamespace, kernel.UserAnonymizeLocaleApplicationMigrationSource{Version: expand, ValidationVersion: validate}, "identity/i18n"},
			{userAnonymizationMFAApplicationNamespace, kernel.UserAnonymizeMFAApplicationMigrationSource{Version: expand, ValidationVersion: validate}, "'identity/mfa'"},
			{userAnonymizationConsumerOwnersNamespace, kernel.UserAnonymizeConsumerOwnerMigrationSource{Version: expand, ValidationVersion: validate}, "'identity/email'"},
		} {
			extra, err := link.source.Load(ctx)
			if err != nil {
				return nil, err
			}
			appendOwned(link.namespace, "identity/postgres", extra,
				migrationGuard{version: expand, schema: "identity", constraintValue: link.value, constraints: []string{ownerTable}})
		}
	}
	if cache != nil {
		const owner ModuleID = "identity/session/postgres"
		schema := cache.repository.Schema
		steps, err := (sessionpg.UserAnonymizeCacheInvalidationMigrationSource{Schema: schema, Version: 1}).Load(ctx)
		if err != nil {
			return nil, err
		}
		appendOwned("identity_session_cache_anonymization_progress", owner, steps, sessionCacheInvalidationStorageGuard(schema))
		if cache.signing != nil {
			ack, err := (sessionpg.UserAnonymizeCacheAcknowledgementMigrationSource{Schema: schema, Version: 1}).Load(ctx)
			if err != nil {
				return nil, err
			}
			appendOwned("identity_session_cache_anonymization_ack", owner, ack, sessionCacheAcknowledgementStorageGuard(schema))
		}
	}
	var issuanceIndex migrations.Source
	var issuanceSchema string
	if cache != nil {
		issuanceIndex, issuanceSchema = cache.targetSource(), cache.repository.Schema
	} else if mfaOTP := n.mfaOTPInputCleanup; mfaOTP != nil && !mfaOTP.config.UseInstalledHistory {
		issuanceIndex, issuanceSchema = mfaOTP.indexSource(), mfaOTP.schema
	}
	if issuanceIndex != nil {
		index, err := issuanceIndex.Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{namespace: UserAnonymizationSessionCacheMigrationNamespace,
			history: index, owners: map[migrations.Version]ModuleID{1: "identity/session/postgres"}, nativeOnly: true, nativeAfterReference: true,
			guards: []migrationGuard{{version: 1, schema: issuanceSchema, tables: []string{"session_issuances_subject_order"}}}})
	}
	catalog, err = s.userAnonymizationLocalePreferenceMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.userAnonymizationImpersonationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.socialOAuthUserAnonymizationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.oneTapUserAnonymizationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.oauthProxyUserAnonymizationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.ssoUserAnonymizationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.apiKeyUserAnonymizationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.userAnonymizationSettlementMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.authorizationUserAnonymizationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.oauthServerUserAnonymizationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.riskUserAnonymizationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.capabilityUserAnonymizationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.userAnonymizationQueuedDeliveryMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.userAnonymizationExpiredDeliveryMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.userAnonymizationResetDeliveryMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.userAnonymizationMagicLinkDeliveryMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.userAnonymizationPasswordChangeOutputMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.userAnonymizationPhoneResetRequestOutputMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.userAnonymizationPasswordChangeInputMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if n.passwordChangeInputObservationHistory {
		catalog, err = appendPasswordChangeUnclaimedInputDiscoveryHistory(ctx, catalog)
		if err != nil {
			return nil, err
		}
	}
	if n.passwordChangeUnclaimedHistory {
		catalog, err = appendPasswordChangeUnclaimedInputRetirementHistory(ctx, catalog)
		if err != nil {
			return nil, err
		}
	}
	if n.passwordChangeAbortedCustodyHistory {
		catalog, err = counterPreparationMigrationCatalog(ctx, catalog)
		if err != nil {
			return nil, err
		}
		catalog, err = appendPasswordChangeAbortedCustodyHistory(ctx, catalog)
		if err != nil {
			return nil, err
		}
	}
	catalog, err = s.userAnonymizationPhoneResetRequestInputMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	if n.phoneResetHistoricalInputHistory {
		catalog, err = appendPhoneResetHistoricalInputRetirementHistory(ctx, catalog, n.phoneResetModernInputHistory, n.phoneResetHistoricalDiscoveryHistory)
		if err != nil {
			return nil, err
		}
	}
	if n.passwordChangeInputHistory && !n.passwordChangeOutputHistory {
		catalog, err = s.userAnonymizationPasswordChangeOriginMigrationCatalog(ctx, catalog)
		if err != nil {
			return nil, err
		}
	}
	catalog, err = s.userAnonymizationPasswordMaterialMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.userAnonymizationPasswordSigninRecordMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.userAnonymizationPasswordMFAPrimaryMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	catalog, err = s.userAnonymizationPasswordReauthenticationRecordMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	return s.userAnonymizationMFAContinuationScopeMigrationCatalog(ctx, catalog)
}

// abortedPasswordPreparationMigrationCatalog appends the exemption last:
// it extends identity_command_preparation_immutable dynamically, so every
// selected migration that redefines that trigger must already have run.
func (s StoreSet) abortedPasswordPreparationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	n := s.state.features.userAnonymization
	if n == nil || !n.eraseAbortedPreparations {
		return catalog, nil
	}
	steps, err := (kernel.UserAnonymizeAbortedPasswordPreparationMigrationSource{Version: 1, ExemptionVersion: 2}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{namespace: abortedPasswordPreparationMigrationNamespace, history: steps,
		owners: map[migrations.Version]ModuleID{1: "identity/postgres", 2: "identity/postgres"},
		guards: []migrationGuard{{version: 1, schema: "identity", functions: []string{"aborted_password_preparation_erasure"}},
			{version: 2, schema: "identity", functions: []string{"aborted_password_preparation_exempt"}}}}), nil
}

// resetCompletionDeclarationMigrationCatalog installs the counter
// preparation history and one declaration widening copy after it, then one
// copy after each selected reset output history, each in its own namespace.
// Every reset output step reinstalls the profile-2 output guard, so a later
// selection runs its output steps and then its own widening copy.
func (s StoreSet) resetCompletionDeclarationMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if !s.state.features.retainResetDeclarations {
		return catalog, nil
	}
	catalog, err := counterPreparationMigrationCatalog(ctx, catalog)
	if err != nil {
		return nil, err
	}
	steps, err := (kernel.UserAnonymizeResetCompletionDeclarationMigrationSource{Version: 1, ValidationVersion: 2}).Load(ctx)
	if err != nil {
		return nil, err
	}
	copyFor := func(namespace string) migrationHistory {
		return migrationHistory{namespace: namespace, history: steps,
			owners: map[migrations.Version]ModuleID{1: "identity/postgres", 2: "identity/postgres"}}
	}
	var resetOutput, phoneOutput bool
	for _, h := range catalog {
		if h.namespace != userAnonymizationPasswordOutputsNamespace {
			continue
		}
		for _, step := range h.history {
			resetOutput = resetOutput || step.Version() == 5
			phoneOutput = phoneOutput || step.Version() == 7
		}
	}
	catalog = append(catalog, copyFor(resetCompletionDeclarationMigrationNamespace))
	if resetOutput {
		catalog = append(catalog, copyFor(resetCompletionDeclarationMigrationNamespace+"_reset"))
	}
	if phoneOutput {
		catalog = append(catalog, copyFor(resetCompletionDeclarationMigrationNamespace+"_phone"))
	}
	return catalog, nil
}

// resetCompletionDeclarationMigrationNamespace owns the widening copies that
// let anonymization erase a retained-declaration reset completion's output.
const resetCompletionDeclarationMigrationNamespace = "identity_reset_declaration"

// userAnonymizationPasswordOutputsNamespace holds the reset output histories.
const userAnonymizationPasswordOutputsNamespace = "identity_user_anonymization_password_outputs"

// expiredRequestInputMigrationCatalog appends request-key expiry when no
// selected history installed it, then the expiry input guard, which extends
// the split request preparation guard installed above.
func (s StoreSet) expiredRequestInputMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	n := s.state.features.userAnonymization
	if n == nil || !n.eraseExpiredRequestInputs {
		return catalog, nil
	}
	installed := false
	for _, h := range catalog {
		for _, step := range h.history {
			installed = installed || step.Name() == "identity_request_key_expiry"
		}
	}
	if !installed {
		expiry, err := s.organizationRequestKeyExpiryHistory(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, expiry)
	}
	steps, err := (kernel.RequestKeyExpiryInputMigrationSource{Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog, migrationHistory{namespace: expiredRequestInputMigrationNamespace, history: steps,
		owners: map[migrations.Version]ModuleID{1: "identity/postgres"},
		guards: []migrationGuard{{version: 1, schema: "identity", functions: []string{"guard_request_key_expiry_input_disposition"}}}}), nil
}

// expiredRequestInputMigrationNamespace owns the guard that lets an expiry
// fence erase a never-started keyed admin password set's sealed input.
const expiredRequestInputMigrationNamespace = "identity_request_key_expiry_input"

// abortedPasswordPreparationMigrationNamespace owns the exemption that lets
// the selected coordinators end aborted password completion preparation.
const abortedPasswordPreparationMigrationNamespace = "identity_aborted_password_preparation"
