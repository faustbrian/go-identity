//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	"github.com/faustbrian/go-identity/i18n"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

const managedEmailChangeLocaleMode = "saved-change-link-locale"
const managedEmailChangeConfiguredLocaleMode = "configured-change-link-locale"
const finnishManagedEmailChangeLinkPrefix = "Vahvista uusi sähköpostiosoitteesi: "

type referenceManagedEmailChangeLocaleWitness struct{ completed bool }

func TestReferencePostgresManagedEmailChangeLinkLocale(t *testing.T) {
	for _, mode := range []string{managedEmailChangeLocaleMode, managedEmailChangeConfiguredLocaleMode} {
		t.Run(mode, func(t *testing.T) {
			witness := &referenceManagedEmailChangeLocaleWitness{}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, emailManagementChange: true, emailChangeCase: mode, localePreferences: true,
				emailChangeLocale: witness,
			})
			if !witness.completed {
				t.Fatal("the genuine managed change-language consumer was not invoked")
			}
		})
	}
}

func configureReferenceManagedEmailChangeLocale(t *testing.T, c *reference.StoreConfiguration, mode string) {
	t.Helper()
	if c.Email == nil || c.Email.Change == nil || c.Email.Change.Native.ChangeNotification == nil ||
		!slices.Equal(c.Email.Change.Native.ChangeNotification.Locales, []string{"en"}) {
		t.Fatal("managed change locale requires the existing native change and unchanged English notice")
	}
	selected := c.Email.Change
	selected.UseStoredLocale = mode == managedEmailChangeLocaleMode
	selected.Native.Delivery.Locales = []string{"en", "fi"}
	for _, template := range c.Delivery.Templates {
		if template.ID == selected.Native.Delivery.TemplateID && template.Version == uint64(selected.Native.Delivery.TemplateVersion) && template.Locale == "en" {
			template.Locale = "fi"
			template.Body = finnishManagedEmailChangeLinkPrefix + template.Body
			c.Delivery.Templates = append(c.Delivery.Templates, template)
			return
		}
	}
	t.Fatal("original new-address confirmation template is missing")
}

func proveReferenceManagedEmailChangeLocale(t *testing.T, ctx context.Context, f liveStores,
	features reference.FeatureSet, workers reference.WorkerSet, messages, noticeRecipients <-chan string,
	deliveries <-chan emailChangeDelivery, origin string, user identity.UserID, cookies []*http.Cookie, csrfWire string,
	freshLogin func(...string) ([]*http.Cookie, string), mode string,
) {
	t.Helper()
	if len(cookies) != 1 || cookies[0].Name != "__Host-session" || deliveries == nil || noticeRecipients == nil {
		t.Fatal("managed change locale requires actual password-cookie and delivery observations")
	}
	// Signup's message was consumed by its genuine journey. Only the parallel
	// sender observation is drained; no queued message or native state changes.
drain:
	for {
		select {
		case <-deliveries:
		default:
			break drain
		}
	}
	reader, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	current, err := reader.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !current.Authenticated {
		t.Fatal("managed change locale has no actual original password session", err)
	}
	original, err := current.Session.Bindings()
	if err != nil || original.TenantID != otpTenant || original.UserID != user || current.Session.CSRFState() == (session.CSRFState{}) {
		t.Fatal("managed change locale lost its original signed-in subject or synchronizer", err)
	}
	csrf, err := session.ParseCSRFToken(csrfWire)
	if err != nil {
		t.Fatal(err)
	}
	cookie := authentication.NewBearerCredential(cookies[0].Value)
	preferences, err := features.LocalePreferences(i18npg.PreferenceCredentials{Bearer: cookie, CSRF: csrf})
	if err != nil {
		t.Fatal("bind the actual authenticated saved-language owner", err)
	}
	preferenceKey := i18n.PreferenceKey{TenantID: otpTenant, SubjectID: user}
	previous, err := preferences.GetPreference(ctx, preferenceKey)
	var absent i18n.PreferenceNotFoundError
	if err != nil && !errors.As(err, &absent) {
		t.Fatal("read the original user's saved-language version", err)
	}
	save := func(locale string, version uint64) i18n.Preference {
		t.Helper()
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		saved, err := preferences.SetPreference(ctx, i18n.PreferenceCommand{Key: preferenceKey, ExpectedVersion: version,
			Locale: locale, ConsentNoticeVersion: localePreferenceNotice, CommandID: command})
		if err != nil || saved.SubjectID != user || saved.Locale != locale || saved.Version != version+1 {
			t.Fatal("save original new-address delivery language through its native owner", err)
		}
		return saved
	}
	finnish := save("fi", previous.Version)
	proofOwner, err := features.CookiePasswordVerification()
	if err != nil {
		t.Fatal(err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant,
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)},
		Action:  "identity.email.change-request", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}}}
	proofCaller := caller.Clone()
	proofCaller.Request.Action = "identity.password.verify"
	proofCaller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: "identity.password.verify"}
	secret, err := primitive.NewSecret([]byte("synthetic-registration-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	proof, err := proofOwner.Verify(ctx, password.CookieVerificationRequest{Request: password.VerificationRequest{
		TenantID: otpTenant, Session: cookie, Password: secret,
		Target: password.VerificationTarget{Purpose: "identity.password.verify", Action: "identity.email.change-request", Audience: "reference-managed-email"},
		Caller: proofCaller, Network: "127.0.0.1", Device: "managed-change-link-locale"}, CSRFToken: csrf})
	if err != nil {
		t.Fatal("approve the actual cookie-bound email change with fresh password proof", err)
	}
	service, err := features.EmailChange()
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("reference-managed-change-link-locale-original"))
	if err != nil {
		t.Fatal(err)
	}
	const candidate = "localized-change-link@example.invalid"
	const oldAddress = "registered@example.invalid"
	request := passwordpg.EmailManagementRequest{Primary: passwordpg.EmailPrimaryRequest{TenantID: otpTenant,
		Session: cookie, CSRFToken: csrf, Proof: proof.Proof, Caller: caller},
		Address: candidate, CallbackURL: origin + "/login", Network: "127.0.0.1"}
	prepared, err := service.ChangeRequestKeyed(ctx, request, key)
	if err != nil || prepared.Outcome != identity.CommitOutcomeCommitted || prepared.CommandID == "" ||
		prepared.AddressID == "" || prepared.IdentifierVersion != 1 || prepared.VerificationVersion != 1 {
		t.Fatal("prepare one genuine pending new-address confirmation", err)
	}
	rawRequest, err := base64.RawURLEncoding.Strict().DecodeString(string(prepared.CommandID))
	if err != nil || len(rawRequest) != 16 {
		t.Fatal("pending change lost its original native command")
	}
	defer clear(rawRequest)
	assertOnePreparation := func() {
		t.Helper()
		var exact bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*)=1 AND bool_and(command_id=$2 AND state='committed') FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.email.change-request')
 AND (SELECT count(*)=1 FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$3 AND identifier_id=$4 AND canonical_value=$5 AND NOT verified AND NOT is_primary AND version=1 AND verification_version=1)
 AND (SELECT count(*)=1 AND bool_and(command_id=$2) FROM identity.delivery_intents WHERE tenant_id=$1 AND command_purpose='identity.email.change-request' AND subject_id=$3 AND purpose='identity.email.verification-request')
 AND (SELECT count(*)=1 FROM identity_password.reauthentication_records WHERE tenant_id=$1 AND user_id=$3 AND consumed_command_id=$2)
 AND (SELECT count(*)=1 AND COALESCE(sum(uses),0)=0 FROM public.capability_identity_one_use WHERE tenant_id=$1 AND origin_command_id=$6)
 AND (SELECT count(*)=0 FROM identity.delivery_intents WHERE tenant_id=$1 AND purpose='identity.email.change-notification')`,
			otpTenant, rawRequest, user, prepared.AddressID, candidate, string(prepared.CommandID)).Scan(&exact); err != nil || !exact {
			t.Fatal("pending change duplicated original address, proof, grant or delivery custody, or notified the old address early", err)
		}
	}
	assertOnePreparation()
	// Attaching the candidate changes identifier authority. A real fresh login
	// selects the later preference; the original request retains its old session.
	englishCookies, englishCSRF := freshLogin(oldAddress)
	if len(englishCookies) != 1 || englishCookies[0].Value == cookies[0].Value {
		t.Fatal("later preference change requires a genuinely fresh original-user session")
	}
	englishSynchronizer, err := session.ParseCSRFToken(englishCSRF)
	if err != nil {
		t.Fatal(err)
	}
	preferences, err = features.LocalePreferences(i18npg.PreferenceCredentials{
		Bearer: authentication.NewBearerCredential(englishCookies[0].Value), CSRF: englishSynchronizer})
	if err != nil {
		t.Fatal(err)
	}
	english := save("en", finnish.Version)
	for range 2 {
		reopened, err := features.EmailChange()
		if err != nil {
			t.Fatal(err)
		}
		retried, err := reopened.ChangeRequestKeyed(ctx, request, key)
		if err != nil || retried != prepared {
			t.Fatal("later saved preference replaced original keyed change-request custody", err)
		}
		assertOnePreparation()
	}
	dispatched, err := workers.ProcessDeliveryOne(ctx, 0)
	if err != nil || !dispatched.Claimed {
		t.Fatal("dispatch the delayed original new-address confirmation", err)
	}
	var body string
	select {
	case body = <-messages:
	case <-ctx.Done():
		t.Fatal("delayed new-address confirmation was not captured")
	}
	select {
	case delivered := <-deliveries:
		if delivered.body != body || delivered.recipient != candidate {
			t.Fatal("original new-address confirmation changed its exact recipient")
		}
	case <-ctx.Done():
		t.Fatal("original new-address recipient observation is missing")
	}
	linkWire := body
	if mode == managedEmailChangeLocaleMode {
		var localized bool
		linkWire, localized = strings.CutPrefix(body, finnishManagedEmailChangeLinkPrefix)
		if !localized {
			t.Fatal("delayed change confirmation lost its original saved Finnish template")
		}
	} else if strings.HasPrefix(body, finnishManagedEmailChangeLinkPrefix) {
		t.Fatal("unselected ordinary change adopted a saved preference instead of its original configured English chain")
	}
	link, err := url.Parse(linkWire)
	if err != nil || link.Scheme != "https" || link.Host == "" {
		t.Fatal("new-address template did not contain its actual confirmation link")
	}
	capabilityProof, err := capability.ParseProof(link.Query().Get("token"), capability.DefaultLimits())
	if err != nil {
		t.Fatal("new-address template lost its original signed proof")
	}
	confirmationCaller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant,
		Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AAAAAAAAAAAAAAAAAAAAAw"},
		Action:  "identity.email.change-confirm", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}}}
	originSpec, _, err := service.ReadManagedVerification(ctx, capabilityProof, confirmationCaller)
	if err != nil || originSpec.Binding.CommandID != prepared.CommandID || originSpec.Binding.UserID != user ||
		originSpec.Binding.OperationID != "identity.email.change-request" || originSpec.Binding.AnonymousFlowID != "" ||
		originSpec.IdentifierID != prepared.AddressID || originSpec.SessionID != string(original.SessionID) || originSpec.SessionVersion != original.Version ||
		originSpec.Payload.CanonicalAddress.Record().Value != candidate || originSpec.Previous.CanonicalAddress != oldAddress {
		t.Fatal("delivered change link lost its original command, subject, session or old/new mailbox lineage", err)
	}
	retried, err := service.ChangeRequestKeyed(ctx, request, key)
	if err != nil || retried != prepared {
		t.Fatal("exact original change request changed after delayed delivery", err)
	}
	assertOnePreparation()
	if extra, err := workers.ProcessDeliveryOne(ctx, 0); err != nil || extra.Claimed {
		t.Fatal("exact request retry created another confirmation delivery", err)
	}
	loaded, err := preferences.GetPreference(ctx, preferenceKey)
	if err != nil || loaded != english {
		t.Fatal("delayed original confirmation delivery overwrote the current English preference", err)
	}
	// Confirmation prepares the separate old-address notice. Keep today's
	// saved language different from that notice's configured English chain.
	noticePreference := save("fi", english.Version)
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	callback, err := url.Parse(request.CallbackURL)
	if err != nil {
		t.Fatal(err)
	}
	confirmationCaller.CorrelationID = string(command)
	confirmation := email.ChangeConfirmRequest{TenantID: otpTenant, CommandID: command, Token: capabilityProof,
		Callback: *callback, Caller: confirmationCaller, Network: "127.0.0.1"}
	confirmed, err := service.ChangeConfirm(ctx, confirmation)
	if err != nil || confirmed.Outcome != identity.CommitOutcomeCommitted || confirmed.Validate() != nil {
		t.Fatal("original localized new-address proof did not complete its native primary change", err)
	}
	projection, err := confirmed.Address.Bindings()
	if err != nil || projection.TenantID != otpTenant || projection.UserID != user || projection.IdentifierID != prepared.AddressID ||
		!projection.Primary || !projection.Verified || projection.IdentifierVersion != 2 || projection.VerificationVersion != 2 {
		t.Fatal("original localized change confirmed another mailbox or replaced its versions", err)
	}
	for range 2 {
		replayed, err := service.ChangeConfirm(ctx, confirmation)
		if err != nil || replayed.Outcome != identity.CommitOutcomeCommitted || !replayed.Replayed || replayed.Address != (identity.IdentifierProjection{}) {
			t.Fatal("exact confirmation retry repeated primary change or address disclosure", err)
		}
		recovered, err := service.ChangeRecover(ctx, email.ChangeRecoveryRequest{Recovery: confirmed.Recovery, Caller: confirmationCaller})
		if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("original confirmation recovery lost committed custody", err)
		}
	}
	dispatched, err = workers.ProcessDeliveryOne(ctx, 0)
	if err != nil || !dispatched.Claimed {
		t.Fatal("dispatch the unchanged original old-address notification", err)
	}
	select {
	case notice := <-messages:
		if notice != emailChangeNotice {
			t.Fatal("saved confirmation language changed the separate old-address notice's English content")
		}
	case <-ctx.Done():
		t.Fatal("old-address notification is missing")
	}
	select {
	case recipient := <-noticeRecipients:
		if recipient != oldAddress {
			t.Fatal("old-address notification did not retain the original recipient")
		}
	case <-ctx.Done():
		t.Fatal("old-address notification recipient is missing")
	}
	select {
	case notice := <-deliveries:
		if notice.body != emailChangeNotice || notice.recipient != oldAddress {
			t.Fatal("native notice delivery changed its own configured content or original old address")
		}
	case <-ctx.Done():
		t.Fatal("old-address native delivery observation is missing")
	}
	var confirmedOriginal bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT verified AND is_primary AND version=2 AND verification_version=2 AND canonical_value=$4 FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND identifier_id=$3)
 AND (SELECT count(*)=1 AND COALESCE(sum(uses),0)=1 FROM public.capability_identity_one_use WHERE tenant_id=$1 AND origin_command_id=$5)
 AND (SELECT count(*)=1 FROM identity.delivery_intents WHERE tenant_id=$1 AND command_id=$6 AND purpose='identity.email.verification-request')
 AND (SELECT count(*)=1 FROM identity.delivery_intents WHERE tenant_id=$1 AND subject_id=$2 AND purpose='identity.email.change-notification')
 AND (SELECT count(*)=1 AND bool_and(state='committed') FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.email.change-confirm')`,
		otpTenant, user, prepared.AddressID, candidate, string(prepared.CommandID), rawRequest).Scan(&confirmedOriginal); err != nil || !confirmedOriginal {
		t.Fatal("original change request/confirmation retries duplicated grant use, address mutation or either delivery", err)
	}
	if extra, err := workers.ProcessDeliveryOne(ctx, 0); err != nil || extra.Claimed {
		t.Fatal("exact change confirmation retry created another old-address notification", err)
	}
	latestCookies, latestCSRF := freshLogin(candidate)
	latestSynchronizer, err := session.ParseCSRFToken(latestCSRF)
	if err != nil || len(latestCookies) != 1 {
		t.Fatal("new verified primary did not obtain its ordinary authenticated session", err)
	}
	preferences, err = features.LocalePreferences(i18npg.PreferenceCredentials{
		Bearer: authentication.NewBearerCredential(latestCookies[0].Value), CSRF: latestSynchronizer})
	if err != nil {
		t.Fatal(err)
	}
	loaded, err = preferences.GetPreference(ctx, preferenceKey)
	if err != nil || loaded != noticePreference {
		t.Fatal("confirmation or old-address notification changed the user's current saved language", err)
	}
}
