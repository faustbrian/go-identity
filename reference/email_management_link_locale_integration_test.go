//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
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

const finnishManagedEmailLinkPrefix = "Vahvista sähköpostiosoitteesi: "

const managedEmailLinkLocaleMode = "saved-link-locale"

func TestReferencePostgresManagedEmailLinkSavedLocale(t *testing.T) {
	var completed bool
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, emailManagementResend: true, emailChangeCase: managedEmailLinkLocaleMode, localePreferences: true,
		emailVerificationLocale: &completed,
	})
	if !completed {
		t.Fatal("the genuine managed verification-language consumer was not invoked")
	}
}

func configureReferenceManagedEmailLinkLocale(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	verification := c.Email.Verification
	verification.UseStoredLocale = true
	selected := &verification.Native.Delivery
	selected.Locales = []string{"en", "fi"}
	for _, template := range c.Delivery.Templates {
		if template.ID == selected.TemplateID && template.Version == uint64(selected.TemplateVersion) && template.Locale == "en" {
			template.Locale = "fi"
			template.Body = finnishManagedEmailLinkPrefix + template.Body
			c.Delivery.Templates = append(c.Delivery.Templates, template)
			return
		}
	}
	t.Fatal("original managed-link delivery template is missing")
}

func proveReferenceManagedEmailLinkLocale(t *testing.T, ctx context.Context, f liveStores,
	features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string,
	origin string, user identity.UserID, cookies []*http.Cookie, csrfWire string,
	freshLogin func(...string) ([]*http.Cookie, string),
) {
	t.Helper()
	if len(cookies) != 1 || cookies[0].Name != "__Host-session" {
		t.Fatal("managed-link locale requires the actual original password session cookie")
	}
	token, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	read, err := reader.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !read.Authenticated {
		t.Fatal("managed-link locale has no genuine original authenticated user", err)
	}
	original, err := read.Session.Bindings()
	if err != nil || original.TenantID != otpTenant || original.UserID != user || read.Session.CSRFState() == (session.CSRFState{}) {
		t.Fatal("managed-link locale selected another user or a non-cookie session", err)
	}
	csrf, err := session.ParseCSRFToken(csrfWire)
	if err != nil {
		t.Fatal(err)
	}
	// These APIs carry the original cookie in their native credential field;
	// both retain cookie transport and the genuine synchronizer requirement.
	cookie := authentication.NewBearerCredential(cookies[0].Value)
	preferences, err := features.LocalePreferences(i18npg.PreferenceCredentials{Bearer: cookie, CSRF: csrf})
	if err != nil {
		t.Fatal("bind the original user's authenticated saved-language owner", err)
	}
	preferenceKey := i18n.PreferenceKey{TenantID: otpTenant, SubjectID: user}
	previous, err := preferences.GetPreference(ctx, preferenceKey)
	var absent i18n.PreferenceNotFoundError
	if err != nil && !errors.As(err, &absent) {
		t.Fatal("observe the real user's current language version", err)
	}
	save := func(locale string, version uint64) i18n.Preference {
		t.Helper()
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		saved, err := preferences.SetPreference(ctx, i18n.PreferenceCommand{Key: preferenceKey, ExpectedVersion: version,
			Locale: locale, ConsentNoticeVersion: localePreferenceNotice, CommandID: command})
		if err != nil || saved.Locale != locale || saved.Version != version+1 || saved.SubjectID != user {
			t.Fatal("save managed-link delivery language through the real preference owner", err)
		}
		return saved
	}
	finnish := save("fi", previous.Version)

	proofOwner, err := features.CookiePasswordVerification()
	if err != nil {
		t.Fatal("managed-link locale requires the selected synchronizer-protected password proof owner", err)
	}
	caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant,
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)},
		Action:  "identity.email.verification-send", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}}}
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
		Target: password.VerificationTarget{Purpose: "identity.password.verify", Action: "identity.email.verification-send", Audience: "reference-managed-email"},
		Caller: proofCaller, Network: "127.0.0.1", Device: "managed-link-locale"}, CSRFToken: csrf})
	if err != nil {
		t.Fatal("authenticate original cookie-bound managed verification intent", err)
	}
	service, err := features.EmailVerification()
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("reference-managed-email-link-locale-original"))
	if err != nil {
		t.Fatal(err)
	}
	const address = "localized-managed-link@example.invalid"
	request := passwordpg.EmailManagementRequest{Primary: passwordpg.EmailPrimaryRequest{TenantID: otpTenant,
		Session: cookie, CSRFToken: csrf, Proof: proof.Proof, Caller: caller},
		Address: address, CallbackURL: origin + "/login", Network: "127.0.0.1"}
	prepared, err := service.VerificationSendKeyed(ctx, request, key)
	if err != nil || prepared.Outcome != identity.CommitOutcomeCommitted || prepared.CommandID == "" ||
		prepared.AddressID == "" || prepared.IdentifierVersion != 1 || prepared.VerificationVersion != 1 {
		t.Fatal("prepare one genuine signed-in managed verification link in Finnish", err)
	}
	rawCommand, err := base64.RawURLEncoding.Strict().DecodeString(string(prepared.CommandID))
	if err != nil || len(rawCommand) != 16 {
		t.Fatal("managed-link request lost its original native command")
	}
	defer clear(rawCommand)
	assertOnePreparation := func() {
		t.Helper()
		var exact bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*)=1 AND bool_and(command_id=$2 AND state='committed') FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.email.verification-send')
 AND (SELECT count(*)=1 FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$3 AND identifier_id=$4 AND canonical_value=$5 AND NOT verified AND NOT is_primary AND version=1 AND verification_version=1)
 AND (SELECT count(*)=1 AND bool_and(command_id=$2) FROM identity.delivery_intents WHERE tenant_id=$1 AND command_purpose='identity.email.verification-send' AND subject_id=$3 AND purpose='identity.email.verification-request')
 AND (SELECT count(*)=1 FROM identity_password.reauthentication_records WHERE tenant_id=$1 AND user_id=$3 AND consumed_command_id=$2)
 AND (SELECT count(*)=1 AND COALESCE(sum(uses),0)=0 FROM public.capability_identity_one_use WHERE tenant_id=$1 AND origin_command_id=$6)`,
			otpTenant, rawCommand, user, prepared.AddressID, address, string(prepared.CommandID)).Scan(&exact); err != nil || !exact {
			t.Fatal("managed-link retry duplicated its original address, proof consumption, signed grant or delivery effect", err)
		}
	}
	assertOnePreparation()
	// The native preparation already retained the rendered delivery. A later
	// preference must not renew the link or rerender the exact original request.
	// Attaching the pending address advanced identifier authority, so changing
	// today's preference uses a genuine fresh signin, not the original session.
	englishCookies, englishCSRF := freshLogin()
	if len(englishCookies) != 1 || englishCookies[0].Name != "__Host-session" || englishCookies[0].Value == cookies[0].Value {
		t.Fatal("current English preference requires the same user's genuinely fresh session")
	}
	englishSynchronizer, err := session.ParseCSRFToken(englishCSRF)
	if err != nil {
		t.Fatal(err)
	}
	preferences, err = features.LocalePreferences(i18npg.PreferenceCredentials{
		Bearer: authentication.NewBearerCredential(englishCookies[0].Value), CSRF: englishSynchronizer})
	if err != nil {
		t.Fatal("bind the genuine current session for the later preference change", err)
	}
	english := save("en", finnish.Version)
	for range 2 {
		reopened, err := features.EmailVerification()
		if err != nil {
			t.Fatal(err)
		}
		retried, err := reopened.VerificationSendKeyed(ctx, request, key)
		if err != nil || retried != prepared {
			t.Fatal("changed current preference replaced the original keyed managed-link receipt", err)
		}
		assertOnePreparation()
	}
	dispatched, err := workers.ProcessDeliveryOne(ctx, 0)
	if err != nil || !dispatched.Claimed {
		t.Fatal("dispatch the delayed original managed verification link", err)
	}
	var body string
	select {
	case body = <-messages:
	case <-ctx.Done():
		t.Fatal("delayed Finnish managed link was not captured")
	}
	linkWire, finnishTemplate := strings.CutPrefix(body, finnishManagedEmailLinkPrefix)
	if !finnishTemplate {
		t.Fatal("delayed managed verification link did not retain the originally selected Finnish template")
	}
	link, err := url.Parse(linkWire)
	if err != nil || link.Scheme != "https" || link.Host == "" {
		t.Fatal("Finnish managed template did not deliver a real verification link")
	}
	capabilityProof, err := capability.ParseProof(link.Query().Get("token"), capability.DefaultLimits())
	if err != nil {
		t.Fatal("Finnish managed template lost its actual signed verification proof")
	}
	confirmationCaller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant,
		Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AAAAAAAAAAAAAAAAAAAAAw"},
		Action:  "identity.email.verification-confirm", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}}}
	originSpec, _, err := service.ReadManagedVerification(ctx, capabilityProof, confirmationCaller)
	if err != nil || originSpec.Binding.CommandID != prepared.CommandID || originSpec.Binding.UserID != user ||
		originSpec.Binding.OperationID != "identity.email.verification-send" || originSpec.Binding.AnonymousFlowID != "" ||
		originSpec.IdentifierID != prepared.AddressID || originSpec.SessionID != string(original.SessionID) ||
		originSpec.SessionVersion != original.Version || originSpec.Payload.CanonicalAddress.Record().Value != address {
		t.Fatal("captured Finnish link is not the original signed-in user's exact managed address and session lineage", err)
	}
	retried, err := service.VerificationSendKeyed(ctx, request, key)
	if err != nil || retried != prepared {
		t.Fatal("original keyed managed-link retry changed after delayed delivery", err)
	}
	assertOnePreparation()
	if extra, err := workers.ProcessDeliveryOne(ctx, 0); err != nil || extra.Claimed {
		t.Fatal("exact managed-link retry created another delivery attempt", err)
	}
	select {
	case <-messages:
		t.Fatal("exact managed-link retry sent a second message")
	default:
	}
	loaded, err := preferences.GetPreference(ctx, preferenceKey)
	if err != nil || loaded != english {
		t.Fatal("delayed original delivery overwrote the user's current English preference", err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	callback, err := url.Parse(request.CallbackURL)
	if err != nil {
		t.Fatal(err)
	}
	confirmationCaller.CorrelationID = string(command)
	confirmed, err := service.VerificationConfirm(ctx, email.VerificationConfirmRequest{TenantID: otpTenant,
		CommandID: command, Token: capabilityProof, Callback: *callback, Caller: confirmationCaller, Network: "127.0.0.1"})
	if err != nil || confirmed.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("delayed original Finnish managed link did not verify its original address", err)
	}
	projection, err := confirmed.Address.Bindings()
	if err != nil || projection.TenantID != otpTenant || projection.UserID != user || projection.IdentifierID != prepared.AddressID ||
		!projection.Verified || projection.IdentifierVersion != 2 || projection.VerificationVersion != 2 {
		t.Fatal("Finnish managed verification confirmed another address or discarded its original versions", err)
	}
	var confirmedOriginal bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT verified AND NOT is_primary AND version=2 AND verification_version=2 AND canonical_value=$4 FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND identifier_id=$3)
 AND (SELECT count(*)=1 AND COALESCE(sum(uses),0)=1 FROM public.capability_identity_one_use WHERE tenant_id=$1 AND origin_command_id=$5)
 AND (SELECT count(*)=1 FROM identity.delivery_intents WHERE tenant_id=$1 AND command_id=$6)`,
		otpTenant, user, prepared.AddressID, address, string(prepared.CommandID), rawCommand).Scan(&confirmedOriginal); err != nil || !confirmedOriginal {
		t.Fatal("delayed Finnish link did not preserve one original address verification, grant use and delivery", err)
	}
}
