//go:build integration

package reference_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/jackc/pgx/v5"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-webauthn"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymization(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true,
	}, true)
}

// The webauthn consumer erases the target's real passkey state after its hold
// is released and applies the acknowledgement to the owner.
func TestReferencePostgresUserAnonymizationWebAuthn(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true, anonymizeWebAuthn: true,
	}, true)
}

// A target with no WebAuthn state is not-applicable to the webauthn consumer,
// which still acknowledges and applies to the owner.
func TestReferencePostgresUserAnonymizationWebAuthnNotApplicable(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true, anonymizeWebAuthn: true, anonymizeWebAuthnAbsent: true,
	}, true)
}

func TestReferencePostgresUserAnonymizationMFAMaterialCleanup(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, activeStepUp: true, regeneration: true,
		passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true, anonymizeMFAMaterialCleanup: true,
	}, true)
}

func TestReferencePostgresUserAnonymizationMFAGeneratedOutputPages(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, activeStepUp: true, regeneration: true,
		passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true,
		anonymizeMFAMaterialCleanup: true, anonymizeMFAGeneratedOutputPages: true,
	}, true)
}

// settlementGraph reports whether t is one of the settlement rows.
func settlementGraph(t *testing.T) bool {
	return t.Name() == referenceUserAnonymizationSettlementTest || t.Name() == referenceUserAnonymizationSettlementNeverComposedTest ||
		t.Name() == referenceUserAnonymizationMFASettlementTest
}

const (
	referenceUserAnonymizationSettlementTest              = "TestReferencePostgresUserAnonymizationSettlement"
	referenceUserAnonymizationSettlementNeverComposedTest = "TestReferencePostgresUserAnonymizationSettlementNeverComposed"
	referenceUserAnonymizationMFASettlementTest           = "TestReferencePostgresUserAnonymizationMFASettlement"
)

// TestReferencePostgresUserAnonymizationMFASettlement commits a settlement
// on the settlement graph that also composes the MFA owners (material cleanup
// and completion): they apply identity/mfa alongside the email, password,
// session, risk, otp, passkey, WebAuthn, delivery, authorization and audit
// owners, so the sweep settles with no composed consumer left open.
func TestReferencePostgresUserAnonymizationMFASettlement(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, userAnonymizationHTTP: true, anonymizeWebAuthn: true, anonymizePasskey: true, anonymizeDeliveryCompletion: true,
		anonymizePasswordCompletion: true, anonymizeRisk: true,
		anonymizeSessionCompletion: true,
		anonymizeOTPCompletion:     true,
		emailManagementResend:      true, emailChangeCase: "graph",
		activeStepUp: true, regeneration: true, anonymizeMFAMaterialCleanup: true, anonymizeMFACompletion: true,
	}, true)
}

// TestReferencePostgresUserAnonymizationSettlementNeverComposed commits a
// settlement through the Reference catalog and sweep, with the frozen
// consumers this graph never composed closed by absence. Until every
// composed consumer has an owner that composes here, this row alone records
// fixture applications for the still-open composed consumers; the journey
// above never does.
func TestReferencePostgresUserAnonymizationSettlementNeverComposed(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, userAnonymizationHTTP: true, anonymizeWebAuthn: true, anonymizePasskey: true, anonymizeDeliveryCompletion: true,
		anonymizePasswordCompletion: true, anonymizeRisk: true,
		anonymizeSessionCompletion: true,
		anonymizeOTPCompletion:     true,
		emailManagementResend:      true, emailChangeCase: "graph",
	}, true)
}

// TestReferencePostgresUserAnonymizationSettlement admits over HTTPS and
// applies the composed consumers whose Reference owners compose in one graph
// (passkey, WebAuthn, delivery, password, session, risk, otp, authorization
// and audit) before the
// settlement sweep.
func TestReferencePostgresUserAnonymizationSettlement(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, userAnonymizationHTTP: true, anonymizeWebAuthn: true, anonymizePasskey: true, anonymizeDeliveryCompletion: true,
		anonymizePasswordCompletion: true, anonymizeRisk: true,
		anonymizeSessionCompletion: true,
		anonymizeOTPCompletion:     true,
		emailManagementResend:      true, emailChangeCase: "graph",
	}, true)
}

func TestReferencePostgresUserAnonymizationHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true, userAnonymizationHTTP: true,
	}, true)
}

func TestReferencePostgresUserAnonymizationPendingStatus(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePendingStatus: true,
	}, true)
}

type referenceUserAnonymizationPolicy struct {
	admin, target identity.UserID
	organizations bool
	// socialLink, when set, decides the public social link journey.
	socialLink *referenceSocialOIDCPolicy
	// enterprise, when set, decides the enterprise provider setup and the
	// enterprise sign-in journey.
	enterprise *referenceEnterpriseOIDCPolicy
}

func (p *referenceUserAnonymizationPolicy) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	if p.enterprise != nil {
		action := string(dc.Request.Action)
		switch {
		case strings.HasPrefix(action, "identity.sso."), strings.HasPrefix(action, "org:sso-"),
			action == "identity.organization.role.create", action == "identity.organization.role.create.recover",
			action == "identity.organization.permission-check":
			return p.enterprise.Decide(ctx, dc)
		}
	}
	if p.organizations && strings.HasPrefix(string(dc.Request.Action), "identity.organization.") {
		return (referenceOrganizationPolicy{}).Decide(ctx, dc)
	}
	switch dc.Request.Action {
	case "identity.account.link-start", "identity.account.link-token", "identity.oauth.callback":
		if p.socialLink != nil {
			return p.socialLink.Decide(ctx, dc)
		}
	}
	if dc.Request.Action == authorization.Action(session.RotateOperation().OperationID) || dc.Request.Action == authorization.Action(session.RevokeFamilyOperation().OperationID) {
		return (referenceAnonymizationRotationSnapshotPolicy{}).Decide(ctx, dc)
	}
	if dc.Request.Action == "identity.session.update" || dc.Request.Action == "identity.session.update.recover" {
		return (referenceAnonymizationUpdateSnapshotPolicy{}).Decide(ctx, dc)
	}
	// The settlement sweep's service account may settle the target only.
	if dc.Request.Action == authorization.Action(identity.UserAnonymizeSettleOperation().OperationID) {
		r := dc.Request
		allow := dc.PolicyRevision == 9 && p.target != "" && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectServiceAccount &&
			r.Subject.ID == referenceSettlementSubject && r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(p.target)
		decision := authorization.Decision{Outcome: authorization.Deny, Revision: dc.PolicyRevision}
		if allow {
			decision.Outcome = authorization.Allow
		}
		return decision, nil
	}
	if dc.Request.Action != identity.UserAnonymizeOperation {
		return (referenceRegistrationPolicy{}).Decide(ctx, dc)
	}
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := dc.Request
	decision := authorization.Decision{Outcome: authorization.Deny, Revision: dc.PolicyRevision}
	if dc.PolicyRevision != 9 || p.admin == "" || p.target == "" || r.Tenant != otpTenant || r.Subject.Kind != authorization.SubjectUser || r.Subject.ID != authorization.SubjectID(p.admin) {
		return decision, nil
	}
	switch r.Resource.Type {
	case "identity.user":
		if r.Resource.ID == authorization.ResourceID(p.target) {
			decision.Outcome = authorization.Allow
		}
	case "identity.request-admission":
		if r.Resource.ID == authorization.ResourceID(identity.UserAnonymizeOperation) {
			decision.Outcome = authorization.Allow
		}
	}
	return decision, nil
}

func configureReferenceUserAnonymization(c *reference.StoreConfiguration) {
	consumers := make(map[string]kernel.StatusConsumerContract)
	for _, owner := range identity.UserAnonymizeConsumers() {
		consumers[owner] = kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("reference:" + owner))}
	}
	c.UserAnonymization = &reference.UserAnonymizationConfiguration{PolicyID: "reference-administrative-privacy", Audience: "reference-user-anonymization", ProofMaximumAge: time.Minute,
		RetentionPolicyVersion: 11, MaximumCascadeDuration: time.Hour, ConsumerContracts: consumers,
		Authorization: referenceAuthorizationAnonymizationKeys(), Audit: referenceAuditAnonymizationKeys(), SettlementSubject: referenceSettlementSubject}
	riskKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(13, [32]byte{0x72})
	if err != nil {
		panic(err) // a constant valid key
	}
	// The risk store is always composed, so its consumer always is.
	c.UserAnonymization.Risk = &reference.UserAnonymizationRiskConfig{CurrentKeyVersion: 13,
		RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{13: riskKey}, BatchSize: 16}
	// Every anonymization graph here composes a capability-issuing feature,
	// so its capability consumer is required.
	configureReferenceCapabilityAnonymization(c)
	c.PasswordVerification.Native.Targets = append(c.PasswordVerification.Native.Targets, passwordpg.ReauthenticationTarget{
		Purpose: "identity.password.verify", Action: identity.UserAnonymizeOperation, Audience: c.UserAnonymization.Audience,
	})
}

// referenceSettlementSubject is the settlement sweep's service account.
const referenceSettlementSubject authorization.SubjectID = "AAAAAAAAAAAAAAAAAAAABQ"

func installReferenceUserAnonymizationIndex(t *testing.T, ctx context.Context, stores reference.StoreSet, pool *database.Pool) {
	t.Helper()
	request := reference.ReferenceMigrationCheckRequest{Modules: []reference.ModuleID{"passkey/postgres"}}
	check, err := stores.ReferenceMigrationCheck(ctx, request)
	if err != nil || len(check.Statuses) != 1 || check.Statuses[0].Compatibility != reference.MigrationRequired {
		t.Fatal("transactional history must leave the required native Passkey index pending", err)
	}
	source, err := stores.UserAnonymizationPasskeyMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace(reference.UserAnonymizationPasskeyMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply the real concurrent Passkey index", err)
	}
	check, err = stores.ReferenceMigrationCheck(ctx, request)
	if err != nil || len(check.Statuses) != 1 || check.Statuses[0].Compatibility != reference.MigrationCompatible {
		t.Fatal("native index did not satisfy the selected graph's readiness", err)
	}
	// Settlement is composed with every user anonymization; its pending
	// cascade index is native-only too.
	settlement, err := stores.UserAnonymizationSettlementIndexMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	indexBackend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	indexBackend, err = indexBackend.ForNamespace(reference.UserAnonymizationSettlementIndexNamespace)
	if err != nil {
		t.Fatal(err)
	}
	indexRunner, err := migrations.NewRunner(settlement, indexBackend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := indexRunner.Up(ctx); err != nil {
		t.Fatal("apply the real concurrent pending cascade index", err)
	}
}

func proveReferenceUserAnonymization(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, policy *referenceUserAnonymizationPolicy, client *http.Client, url, origin string, messages <-chan string, selections *referenceAnonymizationOrganizationSelections, recoverySessions *referenceAnonymizationSSORecovery, cacheProof *referenceSessionCacheProof, localeAbsent bool, toolkit *referenceUserAnonymizationToolkit, nativeTOTPErasure, nativeRecoveryCodeErasure, passwordChangeInputObservation, nativeTOTPProofOrigin, nativeTOTPEnrollmentOutput, riskJourney, capabilityJourney bool) {
	// The settlement journey must reach its sweep, so owner proofs that end
	// their own journeys early carry on in it instead of returning.
	settlementJourney := settlementGraph(t)
	// A settlement journey whose recomposed MFA graph selects MFA completion
	// runs session completion after the MFA block and re-places the
	// admission's hold where its owner proofs need it (see below). MFA
	// completion composes only in that recomposed graph, not in c.
	mfaSettlement := settlementJourney && f.mfaCompletionSelection != nil && f.mfaCompletionSelection.MFACompletion != nil
	if t.Name() == referenceUserAnonymizationMFASettlementTest && !mfaSettlement {
		t.Fatal("the MFA settlement row composes no MFA completion")
	}
	t.Helper()
	owner, err := features.UserAnonymization()
	if err != nil {
		t.Fatal("selected native anonymization handle unavailable", err)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	var updates referenceAnonymizationUpdateSnapshots
	var rotations referenceAnonymizationRotationSnapshots
	var prepareSnapshots func(string, *organizationTestHuman)
	if c.UserAnonymization.EnableUpdateSnapshotSweep && c.UserAnonymization.SessionCompletion == nil {
		updates = newReferenceAnonymizationUpdateSnapshots(t, c)
		prepareSnapshots = func(_ string, human *organizationTestHuman) {
			updates.commit(t, ctx, f, c, human)
		}
	}
	if c.UserAnonymization.EnableRotationSnapshotSweep && c.UserAnonymization.SessionCompletion == nil {
		rotations = newReferenceAnonymizationRotationSnapshots(t, c)
		prepareSnapshots = func(profile string, human *organizationTestHuman) {
			signed, token := referencePasswordLogin(t, ctx, f, &transport, url, origin, nil, c.PasswordSignin.Native, "synthetic-registration-password", profile+"@example.invalid")
			if !signed.SignedIn || signed.SessionID == human.sessionID {
				t.Fatal("rotation fixture requires a separate genuine password session from the enrollment session")
			}
			rotations.commit(t, ctx, f, c, human.user, signed.SessionID, token)
		}
	}
	if selections != nil {
		prepareSnapshots = func(profile string, human *organizationTestHuman) {
			selections.commit(t, ctx, origin, profile, human.user)
		}
	}
	prepare := func(profile string) func(*organizationTestHuman) {
		if prepareSnapshots == nil {
			return nil
		}
		return func(human *organizationTestHuman) { prepareSnapshots(profile, human) }
	}
	const actorProfile, targetProfile = "anonymization-actor", "anonymization-target"
	const registrationPassword = "synthetic-registration-password"
	var targetReauth, actorReauth []referenceNativeReauthenticationOrigin
	withReauthentication := c.UserAnonymization.EnablePasswordReauthenticationRecordSweep
	prepareReauthentication := func(original func(*organizationTestHuman), password string, count uint8, destination *[]referenceNativeReauthenticationOrigin) func(*organizationTestHuman) {
		if !withReauthentication {
			return original
		}
		return func(human *organizationTestHuman) {
			if original != nil {
				original(human)
			}
			*destination = prepareReferenceNativeReauthenticationOrigins(t, ctx, features, *human, password, count)
		}
	}
	prepareActor := prepare(actorProfile)
	if recoverySessions != nil {
		prepareActor = func(actor *organizationTestHuman) {
			recoverySessions.producer.createOrganization(t, ctx, f, features, actor.cookies, actor.csrf)
		}
	}
	actorCookies, actorWire := referenceImpersonationAdminPrepared(t, ctx, &transport, url, origin, features, workers, messages, actorProfile,
		prepareReauthentication(prepareActor, registrationPassword, 1, &actorReauth))
	actor := organizationHumanFromSession(t, ctx, sessions, actorCookies, actorWire)
	withArchive := c.PrivacyArchiveHoldAdministration != nil && c.PrivacyArchiveHoldAdministration.EnableErasure
	var archive referenceLocalErasureArchive
	var locale referenceLocaleAnonymization
	var passwordOutput referenceAnonymizationPasswordChangeOutput
	var durablePasswordOutput referenceAnonymizationPasswordChangeOutputDurable
	targetPassword := registrationPassword
	if c.UserAnonymization.EnablePasswordChangeOutputDurableProgress {
		targetPassword = referenceAnonymizationDurableChangedPassword
	} else if c.UserAnonymization.EnablePasswordChangeOutputSweep || c.UserAnonymization.EnablePasswordChangeInputSweep || c.UserAnonymization.EnablePasswordChangeAbortedCustodyErasure {
		targetPassword = referenceAnonymizationChangedPassword
	}
	targetTransport := transport
	var signupReplay *referenceSignupInputReplay
	if c.UserAnonymization.EnableSignupInputErasure {
		signupReplay = newReferenceSignupInputReplay(t, targetTransport.Transport, "reference-"+targetProfile+"-signup")
		targetTransport.Transport = signupReplay
	}
	var recoveryOrigin referenceNativeEnrollmentRecoveryOrigin
	var abortedEnrollment identity.CommandID
	var unattachedEnrollment identity.CommandID
	selectedMaterial := f.recomposeMFAMaterialCleanup != nil
	var observeEnrollment func(identity.RecoveryQuery, authorization.DecisionContext)
	if nativeRecoveryCodeErasure || nativeTOTPEnrollmentOutput || f.anonymizeNativeTOTPURIOutput || selectedMaterial || f.recomposeTOTPAbortedEnrollmentOutputs != nil || f.anonymizeGenuineMFAEstate != nil {
		observeEnrollment = func(query identity.RecoveryQuery, caller authorization.DecisionContext) {
			recoveryOrigin = captureReferenceNativeEnrollmentRecovery(t, ctx, features, query, caller)
		}
	}
	var proofOrigin referenceNativeTOTPProofOrigin
	var regenerationOrigin referenceNativeRecoveryRegenerationOrigin
	var otpTarget organizationTestHuman
	var otpEnrollment []referenceNativeEnrollmentRecoveryOrigin
	if selectedMaterial {
		const profile = "anonymization-otp-target"
		otpTarget = registerReferenceOrganizationHuman(t, ctx, &transport, url, origin, features, workers, messages, profile)
		_, activeOTP := prepareReferenceAnonymizationOTPFactors(t, ctx, f, features, workers, origin, messages, otpTarget,
			func(query identity.RecoveryQuery, caller authorization.DecisionContext) {
				otpEnrollment = append(otpEnrollment, referenceNativeEnrollmentRecoveryOrigin{query: query, caller: caller.Clone(),
					original: mfa.EnableResult{CommandID: query.CommandID, Outcome: identity.CommitOutcomeCommitted}})
			})
		if len(otpEnrollment) != 2 || otpEnrollment[1].query.RecordID != activeOTP {
			t.Fatal("mixed graph needs genuine active and pending OTP origins")
		}
		// Generate the genuine signed original; denial partitions already run in
		// the focused active-step-up suite, on its own independent subjects.
		otpFixture := f
		otpFixture.config = c
		otpFixture.mfaOTPActiveCase = "material-witness"
		proveReferenceMFAOTPActive(t, ctx, otpFixture, features, workers, otpTarget.cookies[0].Value, otpTarget.csrf, origin,
			mfa.FactorID(activeOTP), otpTarget.user, messages, mfa.OTPAuthenticatedStepUp{}, nil)
	}
	regenerateTarget := f.anonymizeNativeRecoveryRegenerationOutput || selectedMaterial || f.anonymizeGenuineMFAEstate != nil
	var regenerate func()
	var replacementOriginal identity.CommandID
	var recoverReplacement func(context.Context) (mfa.FactorUpdateResult, error)
	var revokeOrigin referenceRetainedTrustedDeviceRevokeOrigin
	var observeSignin func(organizationTestHuman, mfa.FactorID, string)
	if f.anonymizeNativeTOTPReplacementOutput != nil {
		observeSignin = func(human organizationTestHuman, factor mfa.FactorID, code string) {
			replacementOriginal, recoverReplacement = prepareReferenceTOTPReplacementOutputOrigin(t, ctx, f, features, human, factor, code, origin)
		}
	} else if nativeTOTPProofOrigin || regenerateTarget {
		observeSignin = func(human organizationTestHuman, factor mfa.FactorID, code string) {
			if f.anonymizeNativeTrustedDeviceRevokeOutput {
				proofOrigin, revokeOrigin = prepareReferenceRetainedTrustedDeviceRevoke(t, ctx, f, features, human, factor, code, origin)
				return
			}
			original, proof := prepareReferenceNativeTOTPProofOrigin(t, ctx, f, features, human, factor, code, origin)
			proofOrigin = original
			if regenerateTarget {
				regenerate = func() {
					proveReferenceRecoveryRegeneration(t, ctx, f, features, human.cookies[0].Value, human.csrf, origin,
						proof, &transport, url, human.cookies[0].Name,
						func(request mfa.RecoveryRegenerateRequest, query identity.RecoveryQuery, result mfa.RecoveryRegenerateResult) {
							regenerationOrigin = captureReferenceNativeRecoveryRegenerationOrigin(t, ctx, features, request, query, result)
						})
				}
			}
		}
	}
	prepareTarget := prepareReauthentication(prepare(targetProfile), targetPassword, 2, &targetReauth)
	if selectedReferenceEmailLifecycleCheckpoint(t) {
		originalPreparation := prepareTarget
		prepareTarget = func(human *organizationTestHuman) {
			if originalPreparation != nil {
				originalPreparation(human)
			}
			prepareReferenceEmailLifecycleCheckpoint(t, ctx, f, features, c, *human, targetPassword, origin)
			renewReferenceEmailLifecycleCheckpointSession(t, ctx, f, features, c, &targetTransport, url, origin, targetProfile+"@example.invalid", targetPassword, human)
		}
	}
	if fixture := f.anonymizeSSO; fixture != nil && fixture.signIn != nil {
		originalPreparation := prepareTarget
		prepareTarget = func(human *organizationTestHuman) {
			if originalPreparation != nil {
				originalPreparation(human)
			}
			// The enterprise sign-in runs in its own browser and leaves the
			// target's password session untouched.
			fixture.signIn(t, human.user)
		}
	}
	if issuer := f.anonymizeOAuthIssuer; issuer != nil {
		originalPreparation := prepareTarget
		prepareTarget = func(human *organizationTestHuman) {
			if originalPreparation != nil {
				originalPreparation(human)
			}
			// Linking issues no cookie and its credential-epoch change can
			// invalidate the old session; as reference/README.md directs, the
			// target signs in again with password before further work.
			linkReferenceSocialOIDCOnce(t, ctx, f, &targetTransport, url, origin, issuer, *human)
			stale, staleCSRF := human.cookies, human.csrf
			renewReferenceEmailLifecycleCheckpointSession(t, ctx, f, features, c, &targetTransport, url, origin, targetProfile+"@example.invalid", targetPassword, human)
			requireReferenceSocialLinkDenied(t, ctx, &targetTransport, url, origin, stale, staleCSRF, "reference-anonymization-oauth-stale", "with a session the link made stale")
			if proxy := f.anonymizeOAuthProxy; proxy != nil {
				// A real two-origin proxied sign-in records the target's
				// pseudonymous preview account association.
				proxy.prove(t, ctx, c, features, &targetTransport, url, origin, human.user)
			}
		}
	}
	// A confirmed security key moves the factor authority, so the target
	// confirms it after TOTP enrollment and before the TOTP sign-in that
	// issues its session.
	var securityKey referenceAnonymizationSecurityKey
	targetCtx := ctx
	if f.securityKeyStepUpProof != nil {
		targetCtx = context.WithValue(ctx, referenceAdminBeforeSigninKey{}, func(h organizationTestHuman) {
			securityKey = seedReferenceAnonymizationSecurityKey(t, ctx, f, h.user)
		})
	}
	targetCookies, targetWire := referenceAdminThroughMFAObserved(t, targetCtx, &targetTransport, url, origin, features, workers, messages, targetProfile, targetPassword,
		prepareTarget, nil, observeSignin != nil, f.anonymizeNativeTrustedDeviceOutput || f.anonymizeGenuineMFAEstate != nil, observeEnrollment, observeSignin, func(first organizationTestHuman) {
			if estate := f.anonymizeGenuineMFAEstate; estate != nil {
				estate.preparePendingOTP(t, ctx, features, first, targetPassword)
			}
			if f.recomposeTOTPAbortedEnrollmentOutputs != nil {
				request := prepareReferenceNativeTOTPEnrollmentRequest(t, ctx, features, first, targetPassword)
				abortedEnrollment = produceReferenceNativeAbortedTOTP(t, ctx, f, features, request, first.user)
			}
			if f.anonymizeNativeTOTPUnattachedEnrollmentRecovery {
				request := prepareReferenceNativeTOTPEnrollmentRequest(t, ctx, features, first, targetPassword)
				unattachedEnrollment = produceReferenceNativeUnattachedTOTP(t, ctx, f, features, request, first.user)
			}
			if c.UserAnonymization.EnablePasswordSigninRecordSweep {
				// Registration already signs in both accounts. Only the target needs
				// a second original sign-in for a genuine two-page sweep.
				result, _ := referencePasswordLogin(t, ctx, f, &transport, url, origin, nil, c.PasswordSignin.Native, targetPassword, targetProfile+"@example.invalid")
				if !result.SignedIn || result.SessionID == first.sessionID {
					t.Fatal("second genuine signed password sign-in was not established before TOTP enrollment")
				}
			}
			if c.UserAnonymization.EnablePasswordChangeOutputDurableProgress {
				durablePasswordOutput = prepareReferenceAnonymizationPasswordChangeOutputDurable(t, ctx, f, features, first)
			} else if c.UserAnonymization.EnablePasswordChangeOutputSweep || c.UserAnonymization.EnablePasswordChangeInputSweep || c.UserAnonymization.EnablePasswordChangeAbortedCustodyErasure {
				passwordOutput = prepareReferenceAnonymizationPasswordChangeOutput(t, ctx, f, features, first)
			}
			if withArchive {
				archive = prepareReferenceLocalErasureArchive(t, ctx, f, features, c, first)
			}
			if fixture := f.otpOriginExport; fixture != nil {
				// A password-only reauthentication stages the export, which the
				// target's later TOTP factor would forbid; seed both real OTP
				// sign-in sends and export while that profile still applies.
				seedReferenceAnonymousPhoneOrigin(t, ctx, f, client, url, origin, first.user)
				fixture.prove(t, ctx, f, features, c, client, url, origin, first, targetPassword)
			}
			if c.UserAnonymization.LocalePreferences != nil && !localeAbsent {
				locale = prepareReferenceLocaleAnonymization(t, ctx, features, first)
			}
			// Register the key while its password-only enrollment profile is
			// applicable. The same user then enrolls TOTP and signs in with it.
			proveReferencePasskeyWithPassword(t, ctx, features, c, first.user, first.cookies, first.csrf, targetPassword, true, nil,
				func(webauthn.Credential, *ecdsa.PrivateKey, []byte) {})
		})
	target := organizationHumanFromSession(t, ctx, sessions, targetCookies, targetWire)
	if f.securityKeyStepUpProof != nil {
		*f.securityKeyStepUpProof = proveReferenceAnonymizationSecurityKeyStepUpProof(t, ctx, f, features, target, securityKey)
	}
	if f.anonymizeOAuthIssuer != nil {
		requireReferenceSocialLinkDenied(t, ctx, &targetTransport, url, origin, target.cookies, target.csrf, "reference-anonymization-oauth-mfa", "with a password-plus-factor session")
	}
	if regenerate != nil {
		// Record the target's active session identity before regeneration revokes it.
		regenerate()
	}
	var targetMFAOrigin *referencePasswordMFAAnonymizationOrigin
	if c.UserAnonymization.EnablePasswordMFAPrimarySweep {
		// Both actors already produced a genuine MFA primary for session
		// establishment. Leave one further target challenge uncompleted so
		// the original browser can recover it after the sweep.
		originals := prepareReferencePasswordMFAAnonymizationOrigins(t, ctx, &transport, url, origin,
			c.PasswordSignin.Native.CallbackURLs[0], targetPassword, targetProfile+"@example.invalid", 1)
		targetMFAOrigin = &originals[0]
		assertReferenceAnonymizedMFAOriginRecovery(t, ctx, features, *targetMFAOrigin)
	}
	var queuedDelivery referenceQueuedDeliveryAnonymization
	if estate := f.anonymizeGenuineMFAEstate; estate != nil {
		estate.freeze(t, ctx, f, target, recoveryOrigin, proofOrigin, regenerationOrigin, targetMFAOrigin)
	}
	var expiredDelivery referenceExpiredDeliveryAnonymization
	// The delivery completion composes the expired cleaner, so its graphs
	// seed the expired path, never the queued-only one.
	expirySelected := f.expiredDeliveryProof || f.deliveryCompletionProof
	if expirySelected {
		expiredDelivery = prepareReferenceExpiredDeliveryAnonymization(t, ctx, f, features, c, target)
	} else if c.UserAnonymization.QueuedDelivery != nil {
		queuedDelivery = prepareReferenceQueuedDeliveryAnonymization(t, ctx, f, features, c, target)
	}
	if c.UserAnonymization.LocalePreferences != nil && !localeAbsent {
		proveReferenceLocaleDoesNotUseMFASession(t, ctx, features, target, locale.changes[1])
	}
	if f.otpOriginProof && f.otpOriginExport == nil {
		seedReferenceAnonymousPhoneOrigin(t, ctx, f, client, url, origin, target.user)
	}
	if fixture := f.otpOriginExport; fixture != nil {
		fixture.refuseAfterTOTP(t, ctx, f, features, c, target, targetPassword)
	}
	policy.admin, policy.target = actor.user, target.user
	if c.UserAnonymization.EnableUpdateSnapshotSweep && c.UserAnonymization.SessionCompletion == nil {
		updates.freeze(t, ctx, f, target.user, actor.user)
	}
	if c.UserAnonymization.EnableRotationSnapshotSweep && c.UserAnonymization.SessionCompletion == nil {
		rotations.freeze(t, ctx, f, target.user, actor.user)
	}
	if selections != nil {
		selections.freeze(t, ctx, f, target.user, actor.user)
	}
	var accountMembers referenceAnonymizationAccountMembers
	if c.UserAnonymization.EnableAccountMemberSweep && c.UserAnonymization.SessionCompletion == nil {
		accountMembers = prepareReferenceUserAnonymizationAccountMembers(t, ctx, f, c, origin, target.user, actor.user)
	}
	var lastLogin referenceAnonymizationLastLoginMethods
	if c.UserAnonymization.EnableLastLoginMethodSweep && c.UserAnonymization.SessionCompletion == nil {
		lastLogin = prepareReferenceUserAnonymizationLastLoginMethods(t, ctx, f, c, target.user, actor.user)
	}
	credentials := func(cookies []*http.Cookie, wire string) reference.AdminUserAnonymizeSession {
		t.Helper()
		csrf, err := session.ParseCSRFToken(wire)
		if err != nil || len(cookies) != 1 {
			t.Fatal("original authenticated cookie or synchronizer unavailable", err)
		}
		return reference.AdminUserAnonymizeSession{Cookie: auth.NewBearerCredential(cookies[0].Value), CSRF: csrf}
	}
	admin := credentials(actorCookies, actorWire)
	other := credentials(targetCookies, targetWire)
	if recoverySessions != nil {
		recoverySessions.commit(t, ctx, f, target.user, actorCookies[0].Value, admin.CSRF)
	}
	if !withArchive {
		if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(target.user)); err != nil {
			t.Fatal("set independent legal hold for the enrolled target fixture", err)
		}
	}
	preparedID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	input := reference.AdminUserAnonymizeIntent{CommandID: preparedID, TenantID: otpTenant, TargetID: target.user, Reason: "retention-expired", CorrelationID: string(preparedID)}
	if rejected, err := owner.Prepare(ctx, input, other); err == nil || rejected != (identity.Command{}) {
		t.Fatal("target session received an administrator's typed intent", err)
	}
	command, err := owner.Prepare(ctx, input, admin)
	spec, ok := command.UserAnonymize()
	if err != nil || !ok || spec.Binding.ActorID != identity.ActorID(actor.user) || spec.Binding.UserID != target.user ||
		withArchive && spec.ExpectedLegalHoldVersion != 1 || !withArchive && spec.ExpectedLegalHoldVersion < 2 {
		t.Fatal("public preparation did not return the exact administrator, target and hold version", err)
	}
	secret, err := primitive.NewSecret([]byte("synthetic-registration-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	requestKey, err := identity.NewIdempotencyKey([]byte(referenceAnonymizationKey))
	if err != nil {
		t.Fatal(err)
	}
	request := reference.AdminUserAnonymizeKeyRequest{IdempotencyKey: requestKey, TenantID: otpTenant, TargetID: target.user, Reason: input.Reason,
		Password: secret, Network: "127.0.0.1", Device: "reference-anonymization"}
	type authorityVersions struct{ authorization, factor, passkey uint64 }
	read := func(user identity.UserID) authorityVersions {
		t.Helper()
		var result authorityVersions
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT version::bigint FROM authorization_subject_authorities WHERE tenant_id=$1 AND subject_id=$2 AND policy_namespace='identity-self'),
 (SELECT version::bigint FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2),
 COALESCE((SELECT authority_version::bigint FROM identity_passkey.user_handles WHERE tenant_id=$1 AND user_id=$2 AND rp_namespace=$3),0)`,
			otpTenant, string(user), c.Passkey.RPNamespace).Scan(&result.authorization, &result.factor, &result.passkey); err != nil {
			t.Fatal("observe authoritative target or actor states", err)
		}
		return result
	}
	before, actorBefore := read(target.user), read(actor.user)
	if before.authorization == 0 || before.factor == 0 || before.passkey == 0 {
		t.Fatal("the target lacks an independently enrolled authority dimension")
	}
	var issuedBefore int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_password.reauthentication_records p
JOIN identity.commands c USING(tenant_id,purpose,command_id)
WHERE p.tenant_id=$1 AND p.user_id=$2 AND c.state='committed'`, otpTenant, string(actor.user)).Scan(&issuedBefore); err != nil {
		t.Fatal("observe the administrator's committed password proofs before keyed request", err)
	}
	if c.UserAnonymization.EnableSessionCacheInvalidation {
		cacheProof.assertWarmAnonymizationSession(t, ctx, sessions, c.Session.Native.Cookie, targetCookies, target.user)
		cacheProof.assertWarmAnonymizationSession(t, ctx, sessions, c.Session.Native.Cookie, actorCookies, actor.user)
	}
	result, err := referenceAnonymizationRequest(t, ctx, c, owner, request, admin, &transport, url, origin, actorCookies, actorWire, toolkit)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Binding.CommandID == "" || result.Binding.ActorID != identity.ActorID(actor.user) || result.Binding.UserID != target.user || result.UserAnonymize == nil || result.UserAnonymize.Status != identity.RevocationPending || result.UserAnonymize.LegalHold == withArchive {
		t.Fatal("keyed native request did not commit the exact administrator, target and hold disposition", err)
	}
	if c.UserAnonymization.EnablePendingStatus {
		assertReferencePendingStatus(t, ctx, owner, result, admin, result.UserAnonymize.LegalHold, "")
		for _, denied := range []reference.AdminUserAnonymizeSession{other, {Cookie: admin.Cookie}} {
			if got, err := owner.Status(ctx, result.Binding, denied); err == nil || !reflect.DeepEqual(got, kernel.UserAnonymizeStatus{}) {
				t.Fatal("status disclosed a pending cascade without the current administrator and synchronizer", err)
			}
		}
	} else if got, err := owner.Status(ctx, result.Binding, admin); !reflect.DeepEqual(got, kernel.UserAnonymizeStatus{}) || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("unselected status disclosed data or changed the existing graph contract", err)
	}
	if c.UserAnonymization.EnableSessionCacheInvalidation {
		cacheProof.proveAnonymizationInvalidation(t, ctx, features, sessions, c.Session.Native.Cookie, targetCookies, actorCookies, result)
	}
	if read(target.user) != (authorityVersions{before.authorization + 1, before.factor + 1, before.passkey + 1}) || read(actor.user) != actorBefore {
		t.Fatal("native anonymization did not advance exactly the target's authority")
	}
	// This selected witness owns genuine estate construction/admission and an
	// optional real completion continuation, not the historical cleanup assertions.
	if estate := f.anonymizeGenuineMFAEstate; estate != nil {
		estate.admitted(t, ctx, f, features, workers, c, result)
		return
	}
	retry := request
	retry.Password = primitive.Secret{}
	original, err := owner.RequestKeyed(ctx, retry, admin)
	if err != nil || !reflect.DeepEqual(original, result) {
		t.Fatal("same keyed request did not recover the exact receipt without a password", err)
	}
	changed := retry
	changed.Reason = "privacy-requested"
	if denied, err := owner.RequestKeyed(ctx, changed, admin); err == nil || denied.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("same key with a changed reason did not reject the changed intent", err)
	} else if _, ok := errors.AsType[identity.ConflictError](err); !ok {
		t.Fatal("same key with a changed reason did not return a conflict", err)
	}
	if denied, err := owner.RequestKeyed(ctx, retry, other); err == nil || denied.UserAnonymize != nil {
		t.Fatal("a different account can recover the administrator's keyed receipt")
	}
	if read(target.user) != (authorityVersions{before.authorization + 1, before.factor + 1, before.passkey + 1}) || read(actor.user) != actorBefore {
		t.Fatal("keyed recovery or conflict repeated a target or administrator authority effect")
	}
	id := result.Binding.CommandID
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(id))
	if err != nil {
		t.Fatal(err)
	}
	var consumed, events, audited, pending, owners, issued int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity_password.reauthentication_records WHERE tenant_id=$1 AND user_id=$2 AND consumed_command_id=$3 AND consumed_purpose='identity.user.anonymize'),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='identity.anonymization_requested.v1' AND metadata->>'identity.command_id'=$4 AND convert_from(payload,'UTF8')::jsonb->>'cascade_id'=$5 AND convert_from(payload,'UTF8')::jsonb->>'cascade_generation'='1'),
 (SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$3 AND event_id=$6),
 (SELECT count(*) FROM identity.users WHERE tenant_id=$1 AND user_id=$7 AND status='suspended' AND privacy_disposition='anonymization-pending' AND legal_hold=$8),
 (SELECT count(*) FROM identity.user_anonymize_consumers WHERE tenant_id=$1 AND cascade_id=$5 AND generation=1),
 (SELECT count(*) FROM identity_password.reauthentication_records p JOIN identity.commands c USING(tenant_id,purpose,command_id) WHERE p.tenant_id=$1 AND p.user_id=$2 AND c.state='committed')`,
		otpTenant, string(actor.user), key, string(id), string(result.UserAnonymize.CascadeID), result.AuditEventID, string(target.user), !withArchive).Scan(&consumed, &events, &audited, &pending, &owners, &issued); err != nil || consumed != 1 || events != 1 || audited != 1 || pending != 1 || owners != 28 || issued != issuedBefore+1 {
		t.Fatal("the keyed request and retries did not retain exactly one new proof issuance, consumption, audit, event, account fence and owner set", err, consumed, events, audited, pending, owners, issued-issuedBefore)
	}
	if withArchive {
		proveReferenceAnonymizedExportErasure(t, ctx, f, features, c.PrivacyArchiveHoldAdministration.ArchiveRoot, archive, result)
	}
	if selectedReferenceEmailLifecycleCheckpoint(t) {
		proveReferenceEmailLifecycleCheckpoint(t, ctx, f, features, c, result)
		proveReferencePhoneLifecycleCheckpoint(t, ctx, f, features, c, result)
		if settlementJourney {
			// The email proof lifts the admission's hold; the passkey and
			// webauthn proofs that follow need it held, so place it again
			// through the shared hold helper, which advances the hold version
			// and, on placement, the privacy epoch as the native writer does.
			setReferenceUserLegalHold(t, ctx, f, kernel.UserAnonymizeCascadeScope{TenantID: result.Binding.TenantID, UserID: result.Binding.UserID,
				CascadeID: result.UserAnonymize.CascadeID, Generation: result.UserAnonymize.Generation}, true)
		}
	}
	if c.UserAnonymization.LocalePreferences != nil {
		locale.prove(t, ctx, f, features, result, c.UserAnonymization.LocalePreferences.RetainedKeys[referenceLocaleAnonymizationKeyVersion], localeAbsent)
		if c.UserAnonymization.EnablePendingStatus {
			assertReferencePendingStatus(t, ctx, owner, result, admin, false, "identity/i18n")
			if recovered, err := owner.Recover(ctx, result.Binding, admin); err != nil || !reflect.DeepEqual(recovered, result) {
				t.Fatal("owner application or its status read changed the original receipt", err)
			}
		}
	} else if worker, err := features.UserAnonymizationLocalePreferences(); err == nil || worker != nil {
		t.Fatal("account anonymization alone enabled the locale worker")
	}
	if c.UserAnonymization.ImpersonationReasons != nil {
		proveReferenceImpersonationReasonAnonymization(t, ctx, f, features, result)
	} else if worker, err := features.UserAnonymizationImpersonationReasons(); err == nil || worker != nil {
		t.Fatal("account anonymization alone enabled the impersonation reason worker")
	}
	if c.UserAnonymization.SSO != nil {
		proveReferenceSSOAnonymization(t, ctx, f, features, owner, admin, result)
	} else if worker, err := features.UserAnonymizationSSO(); err == nil || worker != nil {
		t.Fatal("account anonymization alone enabled the sso worker")
	}
	if c.UserAnonymization.OAuth != nil {
		proveReferenceOAuthAnonymization(t, ctx, f, features, owner, admin, result)
	} else if worker, err := features.UserAnonymizationOAuth(); err == nil || worker != nil {
		t.Fatal("account anonymization alone enabled the OAuth worker")
	}
	if c.UserAnonymization.OneTap != nil {
		proveReferenceOneTapAnonymization(t, ctx, f, c, features, owner, admin, result)
	} else if worker, err := features.UserAnonymizationOneTap(); err == nil || worker != nil {
		t.Fatal("account anonymization alone enabled the One Tap worker")
	}
	if c.UserAnonymization.OAuthProxy != nil {
		proveReferenceOAuthProxyAnonymization(t, ctx, f, features, owner, admin, result, c, &targetTransport, url, origin)
	} else if worker, err := features.UserAnonymizationOAuthProxy(); err == nil || worker != nil {
		t.Fatal("account anonymization alone enabled the OAuth proxy worker")
	}
	if c.UserAnonymization.APIKey != nil {
		proveReferenceAPIKeyAnonymization(t, ctx, f, features, result)
	} else if worker, err := features.UserAnonymizationAPIKey(); err == nil || worker != nil {
		t.Fatal("account anonymization without API keys enabled the API-key worker")
	}
	// The settlement journeys keep the hold for the webauthn proof and run
	// the risk owner just before their sweep instead.
	if riskJourney && !settlementJourney {
		proveReferenceRiskAnonymization(t, ctx, f, features, result, c)
	}
	// Other journeys assert that no consumer acknowledged, so only the
	// capability journey runs the always-configured worker.
	if capabilityJourney {
		proveReferenceCapabilityAnonymization(t, ctx, f, features, result)
	}
	if c.UserAnonymization.OAuthServer != nil {
		proveReferenceOAuthServerAnonymization(t, ctx, f, features, result)
	} else if worker, err := features.UserAnonymizationOAuthServer(); err == nil || worker != nil {
		t.Fatal("account anonymization without an OAuth server schema enabled the OAuth server worker")
	}
	if c.UserAnonymization.WebAuthn == nil {
		if worker, err := features.UserAnonymizationWebAuthn(); err == nil || worker != nil {
			t.Fatal("account anonymization without a WebAuthn store enabled the webauthn worker")
		}
	} else if f.webauthnAnonymization {
		// The webauthn proof needs the live hold, then releases it and
		// acknowledges its consumer, so it ends the journey: later steps
		// expect neither. The settlement journey carries on to its sweep.
		proveReferenceWebAuthnAnonymization(t, ctx, f, features, result)
		if !settlementJourney {
			return
		}
	}
	if c.UserAnonymization.SessionCompletion != nil && !mfaSettlement {
		// Session completion needs the admission's live hold, so the
		// settlement journey runs it here and carries on. With MFA completion
		// composed it runs after the MFA block instead. That order is test
		// evidence only: the MFA consumer never reads session_store.sessions,
		// but the block's regeneration-output snapshot checks the original
		// command's revoked session, which the session drain erases.
		proveReferenceSessionAnonymizationCompletion(t, ctx, f, features, result, c.Session.Native.Execution.Repository.Schema, !settlementJourney)
		if !settlementJourney {
			return
		}
	}
	// The settlement journey's session-completion and webauthn proofs end
	// their own graphs before these sweep and negative-worker checks, which
	// assume a minimal graph; skip them there as those graphs do.
	if !settlementJourney {
		if selections != nil {
			selections.prove(t, ctx, f, features, result)
		} else if worker, err := features.UserAnonymizationOrganizationSelections(); err == nil || worker != nil {
			t.Fatal("anonymization admission alone enabled the organization-selection worker")
		}
		if recoverySessions != nil {
			recoverySessions.prove(t, ctx, f, features, result)
		} else if worker, err := features.UserAnonymizationSSORecoverySessions(); err == nil || worker != nil {
			t.Fatal("anonymization admission alone enabled the SSO recovery cleanup worker")
		}
		if c.UserAnonymization.EnableUpdateSnapshotSweep {
			proveReferenceUserAnonymizationUpdateSnapshots(t, ctx, f, features, updates, result)
		} else if worker, err := features.UserAnonymizationUpdateSnapshots(); err == nil || worker != nil {
			t.Fatal("anonymization admission alone enabled the update-snapshot worker")
		}
		if c.UserAnonymization.EnableRotationSnapshotSweep {
			proveReferenceUserAnonymizationRotationSnapshots(t, ctx, f, features, c, rotations, result)
		} else if worker, err := features.UserAnonymizationRotationSnapshots(); err == nil || worker != nil {
			t.Fatal("anonymization admission alone enabled the rotation-snapshot worker")
		}
		if c.UserAnonymization.EnableAccountMemberSweep {
			proveReferenceUserAnonymizationAccountMembers(t, ctx, f, features, accountMembers, result)
		} else if worker, err := features.UserAnonymizationAccountMembers(); err == nil || worker != nil {
			t.Fatal("anonymization admission alone enabled the account-member worker")
		}
		if c.UserAnonymization.EnableSessionPayloadSweep {
			proveReferenceUserAnonymizationPayloads(t, ctx, f, features, c, result)
		} else if worker, err := features.UserAnonymizationSessionPayloads(); err == nil || worker != nil {
			t.Fatal("anonymization admission alone enabled the session payload worker")
		}
		if c.UserAnonymization.EnableLastLoginMethodSweep {
			proveReferenceUserAnonymizationLastLoginMethods(t, ctx, f, features, lastLogin, result)
		} else if worker, err := features.UserAnonymizationLastLoginMethods(); err == nil || worker != nil {
			t.Fatal("anonymization admission alone enabled the last-login-method worker")
		}
		if expirySelected {
			expiredDelivery.prove(t, ctx, f, features, result)
			if f.deliveryCompletionProof {
				// The completion follows the erasers; the settlement journey
				// runs it before its sweep instead.
				proveReferenceDeliveryCompletion(t, ctx, f, features, c, result)
			}
		} else if c.UserAnonymization.QueuedDelivery != nil {
			queuedDelivery.prove(t, ctx, f, features, result)
		} else if worker, err := features.UserAnonymizationQueuedDelivery(); err == nil || worker != nil {
			t.Fatal("anonymization admission alone enabled the queued delivery worker")
		}
		if passwordChangeInputObservation {
			proveReferencePasswordChangeInputObservation(t, ctx, f, features, c.UserAnonymization, passwordOutput, result)
		} else if c.UserAnonymization.EnablePasswordChangeOutputDurableProgress {
			durablePasswordOutput.prove(t, ctx, f, features, result)
		} else if c.UserAnonymization.EnablePasswordChangeOutputSweep {
			passwordOutput.prove(t, ctx, f, features, result)
		} else if worker, err := features.UserAnonymizationPasswordChangeOutputs(); err == nil || worker != nil {
			t.Fatal("anonymization admission alone enabled the password-change output worker")
		}
		if fixture, ok := ctx.Value(referencePasswordChangePreparationRecoveryContextKey{}).(*referencePasswordChangePreparationRecoveryFixture); ok && fixture.eraseAfterAdmission {
			fixture.proveErasure(t, ctx, f, features, passwordOutput, result)
		}
		if c.UserAnonymization.EnableSignupOutputErasure {
			if mfaSettlement {
				// The webauthn proof this journey carries on from released the
				// admission's hold; the signup output proof starts from a held
				// target and releases it itself.
				r := result.UserAnonymize
				setReferenceUserLegalHold(t, ctx, f, kernel.UserAnonymizeCascadeScope{TenantID: result.Binding.TenantID, UserID: result.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}, true)
			}
			proveReferenceSignupOutputErasure(t, ctx, f, features, result)
		} else if worker, err := features.UserAnonymizationSignupOutput(); err == nil || worker != nil {
			t.Fatal("anonymization admission alone enabled the signup output worker")
		}
		if signupReplay != nil {
			proveReferenceSignupInputErasure(t, ctx, f, features, c.PasswordSignup.Native.Session.Schema, signupReplay, result)
		} else if worker, err := features.UserAnonymizationSignupInput(); err == nil || worker != nil {
			t.Fatal("anonymization admission alone enabled the signup input worker")
		}
		if c.UserAnonymization.EnablePasswordMaterialErasure {
			proveReferencePasswordMaterialErasure(t, ctx, f, features, result)
		} else if worker, err := features.UserAnonymizationPasswordMaterial(); err == nil || worker != nil {
			t.Fatal("anonymization admission alone enabled the current-verifier worker")
		}
		if c.UserAnonymization.EnablePasswordSigninRecordSweep {
			proveReferencePasswordSigninRecordSweep(t, ctx, f, features, result)
		} else if worker, err := features.UserAnonymizationPasswordSigninRecords(); err == nil || worker != nil {
			t.Fatal("anonymization admission alone enabled the signed sign-in worker")
		}
	}
	if targetMFAOrigin != nil {
		if f.anonymizeMFAContinuationScopes {
			proveReferenceMFAContinuationScopeSweep(t, ctx, f, features, result, *targetMFAOrigin)
		} else {
			proveReferencePasswordMFAPrimarySweep(t, ctx, f, features, result, *targetMFAOrigin)
		}
	} else if worker, err := features.UserAnonymizationPasswordMFAPrimaries(); err == nil || worker != nil {
		t.Fatal("anonymization admission alone enabled the MFA primary worker")
	}
	if !passwordChangeInputObservation {
		if c.UserAnonymization.EnablePasswordChangeInputSweep {
			proveReferencePasswordChangeInputSweep(t, ctx, f, features, passwordOutput, result)
		} else if worker, err := features.UserAnonymizationPasswordChangeInputs(); err == nil || worker != nil {
			t.Fatal("anonymization admission alone enabled the password-change input worker")
		}
	}
	if nativeTOTPErasure {
		proveReferenceNativeTOTPFactorErasure(t, ctx, f, c, result)
	}
	if f.recomposeTOTPStepUpOutputs != nil {
		proveReferenceTOTPStepUpOutputPages(t, ctx, f, features, c, result, proofOrigin)
	} else if f.anonymizeNativeTOTPStepUpOutput {
		proveReferenceNativeTOTPStepUpOutputErasure(t, ctx, f, features, c, result, proofOrigin)
	} else if f.anonymizeNativeTrustedDeviceRevokeOutput {
		proveReferenceRetainedTrustedDeviceRevokeOutputErasure(t, ctx, f, features, c, result, proofOrigin, revokeOrigin)
		return
	} else if nativeTOTPProofOrigin {
		proofOrigin.proveDisposal(t, ctx, f, features, c, result)
	}
	if nativeTOTPEnrollmentOutput {
		proveReferenceNativeTOTPEnrollmentOutputSelection(t, ctx, f, features, c, result, recoveryOrigin)
	}
	if f.recomposeTOTPProvisioningOutputs != nil {
		proveReferenceTOTPProvisioningOutputPages(t, ctx, f, features, c, result, recoveryOrigin)
	} else if f.anonymizeNativeTOTPURIOutput {
		proveReferenceNativeTOTPURIOutputErasure(t, ctx, f, features, c, result, recoveryOrigin)
	}
	if f.recomposeTrustedDeviceOutputs != nil {
		proveReferenceTrustedDeviceOutputPages(t, ctx, f, features, c, result)
	} else if f.anonymizeNativeTrustedDeviceOutput {
		proveReferenceNativeTrustedDeviceOutputErasure(t, ctx, f, c, result)
	}
	if witness := f.anonymizeNativeTOTPReplacementOutput; witness != nil {
		if replacementOriginal == "" || recoverReplacement == nil {
			t.Fatal("target's genuinely committed replacement was not captured before admission")
		}
		witness(t, ctx, f, c, result, replacementOriginal, recoverReplacement)
	}
	if f.anonymizeNativeRecoveryRegenerationOutput {
		proveReferenceNativeRecoveryRegenerationOutputErasure(t, ctx, f, features, c, result, regenerationOrigin)
	}
	if selectedMaterial {
		if mfaSettlement {
			// An earlier owner proof released the admission's hold; the
			// material proofs below start from a held target, as every other
			// material journey does, so place it again the way the native
			// hold writer does (hold and privacy epoch advance). The block
			// releases it again before any later proof runs.
			r := result.UserAnonymize
			setReferenceUserLegalHold(t, ctx, f, kernel.UserAnonymizeCascadeScope{TenantID: result.Binding.TenantID, UserID: result.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}, true)
		}
		policy.target = otpTarget.user
		tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND NOT legal_hold`, string(result.Binding.TenantID), string(otpTarget.user))
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("place the independent OTP target's hold before admission", err)
		}
		otpRequest := request
		otpRequest.TargetID = otpTarget.user
		otpRequest.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("reference-mfa-material-otp-admission"))
		if err != nil {
			t.Fatal(err)
		}
		otpAdmission, err := owner.RequestKeyed(ctx, otpRequest, admin)
		if err != nil || otpAdmission.Outcome != identity.CommitOutcomeCommitted || otpAdmission.Binding.UserID != otpTarget.user ||
			otpAdmission.UserAnonymize == nil || !otpAdmission.UserAnonymize.LegalHold {
			t.Fatal("real administrator could not admit the independent held OTP target", err)
		}
		worker, active, finish := proveReferenceMFAMaterialCleanupRollout(t, ctx, f, features, f.recomposeMFAMaterialCleanup)
		release := func(user identity.UserID) {
			t.Helper()
			tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(result.Binding.TenantID), string(user))
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatal("release the genuine target's hold before selected material cleanup", err)
			}
		}
		proveOutputHold := proveReferenceMFAMaterialOutputHold
		if f.anonymizeMFAGeneratedOutputPages {
			proveOutputHold = proveReferenceMFAGeneratedOutputHold
		}
		totpPages := proveReferenceMFAMaterialPages(t, ctx, f, worker, result)
		totpOutputs := proveOutputHold(t, ctx, f, active, result, worker, recoveryOrigin, referenceNativeEnrollmentRecoveryOrigin{}, nil,
			regenerationOrigin, otpEnrollment[1].query.CommandID)
		otpPages := proveReferenceMFAMaterialPages(t, ctx, f, worker, otpAdmission)
		otpOutputs := proveOutputHold(t, ctx, f, active, otpAdmission, worker, referenceNativeEnrollmentRecoveryOrigin{},
			otpEnrollment[1], &otpEnrollment[0], referenceNativeRecoveryRegenerationOrigin{}, recoveryOrigin.query.CommandID, regenerationOrigin.query.CommandID)
		release(result.Binding.UserID)
		if !f.anonymizeMFAGeneratedOutputPages {
			proveReferenceMFAMaterialCommitFailure(t, ctx, f, worker, result, regenerationOrigin, c.UserAnonymization)
		}
		totpOutputs()
		totpPages()
		release(otpAdmission.Binding.UserID)
		otpOutputs()
		otpPages()
		finish()
		if f.recomposeMFACompletion != nil {
			proveReferenceMFACompletion(t, ctx, f, result, otpAdmission)
		}
		if f.securityKeyStepUpProof != nil {
			// The step-up proof is erased only by the completion sweep.
			var remains bool
			if f.recomposeMFACompletion == nil || *f.securityKeyStepUpProof == "" || f.pool.Raw().QueryRow(ctx, `SELECT record IS NOT NULL FROM identity_mfa.security_key_factor_verifications WHERE proof_id=$1`, *f.securityKeyStepUpProof).Scan(&remains) != nil || remains {
				t.Fatal("the target's step-up proof did not reach the completion sweep")
			}
		}
	}
	if nativeRecoveryCodeErasure {
		installReferenceNativeRecoveryCodeErasure(t, ctx, f.pool)
		proveReferenceNativeRecoveryCodeErasure(t, ctx, f, features, c, result, recoveryOrigin)
	}
	if withReauthentication {
		proveReferencePasswordReauthenticationRecordSweep(t, ctx, f, features, result, targetReauth, actorReauth)
	} else if worker, err := features.UserAnonymizationPasswordReauthenticationRecords(); err == nil || worker != nil {
		t.Fatal("anonymization admission alone enabled the password reauthentication worker")
	}
	if f.recomposeTOTPAbortedEnrollmentOutputs != nil {
		proveReferenceTOTPAbortedEnrollmentOutputErasure(t, ctx, f, features, result, abortedEnrollment, recoveryOrigin)
	}
	if f.anonymizeNativeTOTPUnattachedEnrollmentRecovery {
		proveReferenceNativeTOTPUnattachedSettlement(t, ctx, f, features, c, result, unattachedEnrollment)
	}
	if f.recomposePasswordCompletion != nil {
		proveReferencePasswordCompletion(t, ctx, f, result)
	}
	if mfaSettlement && c.UserAnonymization.SessionCompletion != nil {
		// After every proof that snapshots the target's sessions; the MFA
		// block and the webauthn proof both leave the target released.
		proveReferenceSessionAnonymizationCompletion(t, ctx, f, features, result, c.Session.Native.Execution.Repository.Schema, false)
	}
	proveReferenceAuthorizationAnonymization(t, ctx, f, features, result)
	proveReferenceAuditAnonymization(t, ctx, f, features, result)
	if f.otpOriginProof {
		proveReferenceOTPOriginErasure(t, ctx, f, features, result)
	}
	if settlementJourney {
		if f.deliveryCompletionProof {
			// The delivery consumer completes once every payload is erased,
			// and its owner applies the acknowledgement before the sweep.
			proveReferenceDeliveryCompletion(t, ctx, f, features, c, result)
		}
		if riskJourney {
			proveReferenceRiskAnonymization(t, ctx, f, features, result, c)
		}
		// The settlement journey sweeps after every owner proof above.
		if mfaSettlement {
			// The MFA material block pointed the policy at its independent OTP
			// target; the sweep's service account may settle only the
			// journey's own target.
			policy.target = result.Binding.UserID
		}
		proveReferenceUserAnonymizationSettlement(t, ctx, f, features, result)
	}
}

// proveReferenceUserAnonymizationSettlement drives the HTTPS-admitted
// anonymization to its terminal state through the composed settlement sweep.
// Composed consumers are applied by their own owners; only uncomposed ones
// that never-composed closure cannot prove absent get fixture rows.
func proveReferenceUserAnonymizationSettlement(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, result identity.CommandResult) {
	t.Helper()
	worker, err := features.UserAnonymizationSettlement()
	if err != nil {
		t.Fatal("settlement worker is not composed with user anonymization", err)
	}
	t.Log("settlement journey: sweeping the admitted cascade")
	scope := kernel.UserAnonymizeCascadeScope{TenantID: result.Binding.TenantID, UserID: result.Binding.UserID, CascadeID: result.UserAnonymize.CascadeID, Generation: result.UserAnonymize.Generation}
	sweep := func() reference.UserAnonymizationSettlementSweep {
		t.Helper()
		bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		var all reference.UserAnonymizationSettlementSweep
		var cursor kernel.UserAnonymizePendingCursor
		for range 100 {
			page, err := worker.Sweep(bounded, cursor, 8)
			if err != nil {
				t.Fatal("settlement sweep", err)
			}
			all.Settled = append(all.Settled, page.Settled...)
			all.Pending = append(all.Pending, page.Pending...)
			all.Failed = append(all.Failed, page.Failed...)
			if !page.More {
				return all
			}
			cursor = page.Next
		}
		t.Fatal("settlement sweep did not finish")
		return all
	}
	state := func() (string, string) {
		t.Helper()
		var cascade, user string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT c.state,u.status FROM identity.user_anonymize_cascades c JOIN identity.users u ON (u.tenant_id,u.user_id)=(c.tenant_id,c.user_id)
 WHERE c.tenant_id=$1 AND c.cascade_id=$2`, string(scope.TenantID), string(scope.CascadeID)).Scan(&cascade, &user); err != nil {
			t.Fatal(err)
		}
		return cascade, user
	}
	// capability/postgres has its Reference worker: revoke and apply it
	// before the sweep, so the closure counts its real owner application.
	capability, err := features.UserAnonymizationCapability()
	if err != nil {
		t.Fatal("capability worker is not composed with user anonymization", err)
	}
	for calls := 1; ; calls++ {
		if calls > 64 {
			t.Fatal("capability revocation did not converge")
		}
		done, err := capability.Contribute(ctx, scope)
		if err != nil {
			t.Fatal("capability revocation batch", err)
		}
		if done.State == capabilitypg.UserAnonymizeApplied || done.State == capabilitypg.UserAnonymizeNotApplicable {
			break
		}
	}
	if _, err := capability.ApplyToOwner(ctx, scope); err != nil {
		t.Fatal("capability owner application", err)
	}
	if f.otpCompletionProof {
		proveReferenceOTPOwnerApplication(t, ctx, features, scope)
	}
	first := sweep()
	var blocked []string
	pending := false
	for _, p := range first.Pending {
		if p.Scope == scope && p.Blocked.Consumers > 0 {
			pending, blocked = true, p.Blocked.ConsumerIDs
		}
	}
	for _, failure := range first.Failed {
		t.Log("settlement sweep failure", failure.Err)
	}
	// Composed consumers must be applied by their own owners, never closed
	// by a fixture row. The ledger names what this graph composes.
	rows, err := f.pool.Raw().Query(ctx, `SELECT consumer_id FROM identity.composed_lifecycle_consumers ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	composed, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	var unapplied []string
	for _, id := range blocked {
		if slices.Contains(composed, id) {
			unapplied = append(unapplied, id)
		}
	}
	// missingOwners is an explicit, sorted allowlist of composed consumers
	// still open in this graph: an owner whose proof does not yet compose
	// with this graph's (mfa; none in the MFA settlement row). It must equal
	// the composed
	// but unapplied set exactly, so it can only shrink: a pinned consumer
	// that its real worker now applies, or that this graph stops composing,
	// fails here until its commit removes it. An empty list asserts settled.
	missingOwners := []string{"identity/mfa"}
	if t.Name() == referenceUserAnonymizationMFASettlementTest {
		// This graph applies identity/mfa through its own owners too.
		missingOwners = []string{}
	}
	if !pending || len(first.Settled) != 0 || len(first.Failed) != 0 {
		t.Fatal("an open closure did not stay pending in the sweep", composed, blocked, first.Failed)
	}
	if !slices.Equal(unapplied, missingOwners) {
		t.Fatal("composed consumers without an owner application differ from the pinned set", unapplied, "composed", composed)
	}
	if cascade, user := state(); cascade != "pending" || user == "anonymized" {
		t.Fatal("a pending sweep wrote the terminal state", cascade, user)
	}
	var events int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.outbox_messages WHERE topic='identity.anonymized.v1'`).Scan(&events); err != nil || events != 0 {
		t.Fatal("a pending sweep emitted identity.anonymized.v1", events, err)
	}
	neverComposedRow := t.Name() == referenceUserAnonymizationSettlementNeverComposedTest
	if len(missingOwners) != 0 && !neverComposedRow {
		return
	}
	// Uncomposed consumers that never-composed closure cannot prove absent
	// (off-database or unknowable) get fixture owner applications. Only the
	// never-composed row also records the still-open composed consumers, so
	// the commit can run before every owner exists.
	fixtured := []string{}
	for _, id := range blocked {
		if !slices.Contains(composed, id) || neverComposedRow {
			fixtured = append(fixtured, id)
		}
	}
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumer_applications(tenant_id,cascade_id,generation,consumer_id,acknowledgement_digest,evidence_key_version,applied_at)
 SELECT m.tenant_id,m.cascade_id,m.generation,m.consumer_id,decode(repeat('5a',32),'hex'),1,statement_timestamp() FROM identity.user_anonymize_consumers m
 WHERE m.tenant_id=$1 AND m.cascade_id=$2 AND m.consumer_id=ANY($3::text[]) AND NOT EXISTS (SELECT 1 FROM identity.user_anonymize_consumer_applications a
  WHERE (a.tenant_id,a.cascade_id,a.generation,a.consumer_id)=(m.tenant_id,m.cascade_id,m.generation,m.consumer_id))`, string(scope.TenantID), string(scope.CascadeID), fixtured); err != nil {
		t.Fatal("record the fixture owner applications", err)
	}
	second := sweep()
	settled := false
	for _, s := range second.Settled {
		settled = settled || s == scope
	}
	if !settled || len(second.Failed) != 0 {
		t.Fatal("the closed cascade did not settle in the sweep", second.Failed)
	}
	cascade, user := state()
	if user != "anonymized" || cascade != "anonymized" && cascade != "anonymized-held" {
		t.Fatal("settlement terminal state", cascade, user)
	}
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.outbox_messages WHERE topic='identity.anonymized.v1'`).Scan(&events); err != nil || events != 1 {
		t.Fatal("settlement did not emit exactly one identity.anonymized.v1", events, err)
	}
	// The never-composed consumers were closed by absence rows the settle
	// itself committed, through the Reference-installed absence history.
	var absent int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.user_anonymize_consumer_applications
 WHERE tenant_id=$1 AND cascade_id=$2 AND absence_reason='never-composed' AND acknowledgement_digest IS NULL`, string(scope.TenantID), string(scope.CascadeID)).Scan(&absent); err != nil || absent == 0 {
		t.Fatal("settlement recorded no never-composed absence rows", absent, err)
	}
	t.Log("settlement committed with", absent, "never-composed consumers closed by absence")
	third := sweep()
	for _, s := range third.Settled {
		if s == scope {
			t.Fatal("a settled cascade was swept again")
		}
	}
}

func installReferenceNativeRecoveryCodeErasure(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	base := mfapg.RecoveryMigrationSource{Base: mfapg.TOTPFactorMigrationSource{Base: mfapg.ContinuationMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	history, err := (mfapg.UserAnonymizeRecoveryCodeErasureMigrationSource{Base: base, Version: 5300}).Load(ctx)
	if err != nil {
		t.Fatal("load the native recovery material migration", err)
	}
	// This disposable Reference graph installed the original MFA history.
	// Apply only the native forward suffix to genuinely populated enrollment rows.
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal("begin native recovery material migration", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal("apply the native recovery material migration", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit the native recovery material migration", err)
	}
}

func assertReferencePendingStatus(t *testing.T, ctx context.Context, owner *reference.UserAnonymizationService, original identity.CommandResult, admin reference.AdminUserAnonymizeSession, hold bool, applied string) {
	t.Helper()
	receipt := original.UserAnonymize
	wantHoldVersion := receipt.LegalHoldVersion
	if hold != receipt.LegalHold {
		wantHoldVersion++
	}
	assertReferencePendingStatusAtHoldVersion(t, ctx, owner, original, admin, hold, wantHoldVersion, applied)
}

func assertReferencePendingStatusAtHoldVersion(t *testing.T, ctx context.Context, owner *reference.UserAnonymizationService, original identity.CommandResult, admin reference.AdminUserAnonymizeSession, hold bool, wantHoldVersion uint64, applied string) {
	t.Helper()
	got, err := owner.Status(ctx, original.Binding, admin)
	receipt := original.UserAnonymize
	ids := identity.UserAnonymizeConsumers()
	if err != nil || len(ids) != 28 || len(got.Consumers) != len(ids) || got.CascadeID != receipt.CascadeID ||
		got.Generation != receipt.Generation || got.ManifestVersion != receipt.ManifestVersion || got.RetentionPolicyVersion != receipt.RetentionPolicyVersion ||
		got.State != identity.RevocationPending || got.LegalHold != hold || got.LegalHoldVersion != wantHoldVersion ||
		got.ObservedAt.IsZero() || !got.ObservedAt.Before(got.Deadline) || got.DeadlineBreached {
		t.Fatal("status did not report the exact original pending cascade, current hold and live deadline", err)
	}
	for i, consumer := range got.Consumers {
		if consumer.ID != ids[i] || consumer.ContractVersion != 1 || (consumer.OwnerAppliedAt != nil) != (consumer.ID == applied) ||
			consumer.OwnerAppliedAt != nil && (consumer.OwnerAppliedAt.IsZero() || consumer.OwnerAppliedAt.After(got.ObservedAt)) {
			t.Fatal("status did not preserve the exact frozen contract or the recorded owner application", i)
		}
	}
}

// installReferenceUserAnonymizationWebAuthnHistory applies the selected
// webauthn consumer history with the native runner after Reference's
// transactional plan, as its indexes build CONCURRENTLY.
func installReferenceUserAnonymizationWebAuthnHistory(t *testing.T, ctx context.Context, stores reference.StoreSet, pool *database.Pool) {
	t.Helper()
	source, err := stores.UserAnonymizationWebAuthnMigrations(ctx)
	if err != nil {
		t.Fatal("obtain selected webauthn anonymization history", err)
	}
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace(reference.UserAnonymizationWebAuthnMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply native webauthn anonymization history", err)
	}
}
