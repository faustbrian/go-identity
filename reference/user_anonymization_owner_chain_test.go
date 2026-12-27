package reference

import (
	"context"
	"errors"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizationOwnerChainOrderRefusesNarrowingAfterWidening(t *testing.T) {
	chain := []string{
		userAnonymizationApplicationsNamespace, userAnonymizationCacheApplicationNamespace,
		userAnonymizationLocaleApplicationNamespace, userAnonymizationMFAApplicationNamespace,
		userAnonymizationConsumerOwnersNamespace,
	}
	catalog := func(namespaces ...string) []migrationHistory {
		out := make([]migrationHistory, 0, len(namespaces)+1)
		out = append(out, migrationHistory{namespace: "identity"})
		for _, namespace := range namespaces {
			out = append(out, migrationHistory{namespace: namespace})
		}
		return out
	}
	if err := requireUserAnonymizationOwnerChainOrder(catalog(chain...)); err != nil {
		t.Fatal("the fixed chain was refused", err)
	}
	if err := requireUserAnonymizationOwnerChainOrder(catalog()); err != nil {
		t.Fatal("a composition without owner applications was refused", err)
	}
	for _, narrowing := range []string{userAnonymizationCacheApplicationNamespace, userAnonymizationLocaleApplicationNamespace, userAnonymizationMFAApplicationNamespace} {
		var conflict identity.ConflictError
		if err := requireUserAnonymizationOwnerChainOrder(catalog(append(chain, narrowing)...)); !errors.As(err, &conflict) {
			t.Fatal("a per-consumer source after the widening was accepted", narrowing, err)
		}
	}
}

func TestUserAnonymizationOwnerApplicationsComposed(t *testing.T) {
	for _, test := range []struct {
		name  string
		state userAnonymizationState
		want  bool
	}{
		{"none", userAnonymizationState{}, false},
		{"pending status", userAnonymizationState{pendingStatus: true}, true},
		{"locale history", userAnonymizationState{localeOwnerApplicationHistory: true}, true},
		{"cache cleanup without owner application", userAnonymizationState{sessionCacheCleanup: &userAnonymizationSessionCacheState{}}, false},
		{"cache owner application", userAnonymizationState{sessionCacheCleanup: &userAnonymizationSessionCacheState{applyToOwner: true}}, true},
		{"oauth erasure without owner application", userAnonymizationState{oauth: &oauthpg.UserAnonymization{}}, false},
		{"oauth owner application", userAnonymizationState{oauthApplication: &kernel.UserAnonymizeOAuthApplication{}}, true},
		{"oauth proxy owner application", userAnonymizationState{oauthProxy: &userAnonymizationOAuthProxyState{}}, true},
		{"onetap erasure without owner application", userAnonymizationState{oneTap: &oauthpg.OneTapUserAnonymization{}}, false},
		{"onetap owner application", userAnonymizationState{oneTapApplication: &kernel.UserAnonymizeOneTapApplication{}}, true},
		{"email owner application", userAnonymizationState{emailApplication: true}, true},
		{"phone owner application", userAnonymizationState{phoneApplication: true}, true},
	} {
		if got := test.state.ownerApplicationsComposed(); got != test.want {
			t.Fatal(test.name, got)
		}
	}
}

// The OAuth anonymization history follows the kernel cascade it references,
// in its own namespace, only when the consumer is composed.
func TestSocialOAuthUserAnonymizationMigrationCatalog(t *testing.T) {
	base := []migrationHistory{{namespace: "identity"}}
	for _, state := range []*userAnonymizationState{nil, {}} {
		stores := StoreSet{state: &storeState{features: &featureState{userAnonymization: state}}}
		got, err := stores.socialOAuthUserAnonymizationMigrationCatalog(context.Background(), base)
		if err != nil || len(got) != 1 {
			t.Fatal("an uncomposed consumer added history", err)
		}
	}
	stores := StoreSet{state: &storeState{features: &featureState{userAnonymization: &userAnonymizationState{oauthSchema: "oauth_rp", oauth: &oauthpg.UserAnonymization{}}}}}
	got, err := stores.socialOAuthUserAnonymizationMigrationCatalog(context.Background(), base)
	if err != nil || len(got) != 2 {
		t.Fatal("the composed consumer did not add its history", err)
	}
	h := got[1]
	if h.namespace != "identity_social_user_anonymization" || len(h.history) != 2 || h.owners[1] != "identity/oauth/postgres" || h.owners[2] != "identity/oauth/postgres" ||
		len(h.guards) != 1 || h.guards[0].schema != "oauth_rp" || h.guards[0].tables[0] != "user_anonymize_acknowledgements" {
		t.Fatal("unexpected OAuth anonymization history", h.namespace, len(h.history), h.owners, h.guards)
	}
}

// User anonymization with SocialOAuth must compose the OAuth worker, and the
// worker needs SocialOAuth with unlink revocation history.
func TestUserAnonymizationOAuthCompleteness(t *testing.T) {
	social := func(revocationHistory bool) *SocialOAuthConfiguration {
		return &SocialOAuthConfiguration{RetainUnlinkRevocationHistory: revocationHistory}
	}
	oauth := &UserAnonymizationOAuthConfig{CurrentKeyVersion: 1}
	for name, test := range map[string]struct {
		social *SocialOAuthConfiguration
		oauth  *UserAnonymizationOAuthConfig
		valid  bool
	}{
		"neither":                           {nil, nil, true},
		"both with revocation history":      {social(true), oauth, true},
		"social without the worker":         {social(true), nil, false},
		"worker without social":             {nil, oauth, false},
		"worker without revocation history": {social(false), oauth, false},
	} {
		err := validateUserAnonymizationSelection(StoreConfiguration{SocialOAuth: test.social, UserAnonymization: &UserAnonymizationConfiguration{OAuth: test.oauth}})
		// The rule runs first, so the rest of this minimal graph may still be
		// refused after it; only the OAuth completeness rule is under test.
		var invalid identity.InvalidInputError
		refused := errors.As(err, &invalid) && invalid.Field == "reference_user_anonymization_oauth"
		if refused == test.valid {
			t.Fatal(name, err)
		}
	}
}

func TestUserAnonymizationOwnerChainRequiresLaneApplications(t *testing.T) {
	for _, test := range []struct {
		name  string
		state userAnonymizationState
		field string
	}{
		{"no owner chain", userAnonymizationState{}, ""},
		{"email and phone alone", userAnonymizationState{emailApplication: true, phoneApplication: true}, ""},
		{"pending status without either", userAnonymizationState{pendingStatus: true}, "reference_user_anonymization_email_owner_application"},
		{"locale application without email", userAnonymizationState{localeOwnerApplicationHistory: true, phoneApplication: true}, "reference_user_anonymization_email_owner_application"},
		{"email without phone", userAnonymizationState{emailApplication: true}, "reference_user_anonymization_phone_owner_application"},
		{"pending status with both", userAnonymizationState{pendingStatus: true, emailApplication: true, phoneApplication: true}, ""},
		{"password completion alone selects the chain", userAnonymizationState{passwordCompletion: &passwordCompletionState{}}, "reference_user_anonymization_email_owner_application"},
	} {
		err := test.state.requireLaneOwnerApplications()
		var invalid identity.InvalidInputError
		if test.field == "" && err != nil || test.field != "" && (!errors.As(err, &invalid) || invalid.Field != test.field) {
			t.Fatal(test.name, err)
		}
	}
}

// User anonymization with OAuthProxyPreview must compose the proxy worker, and
// only with it.
func TestUserAnonymizationOAuthProxyCompleteness(t *testing.T) {
	for name, test := range map[string]struct {
		preview *OAuthProxyPreviewConfiguration
		proxy   *UserAnonymizationOAuthConfig
		valid   bool
	}{
		"neither":                    {nil, nil, true},
		"both":                       {&OAuthProxyPreviewConfiguration{}, &UserAnonymizationOAuthConfig{CurrentKeyVersion: 1}, true},
		"preview without the worker": {&OAuthProxyPreviewConfiguration{}, nil, false},
		"worker without preview":     {nil, &UserAnonymizationOAuthConfig{CurrentKeyVersion: 1}, false},
	} {
		err := validateUserAnonymizationSelection(StoreConfiguration{OAuthProxyPreview: test.preview, UserAnonymization: &UserAnonymizationConfiguration{OAuthProxy: test.proxy}})
		var invalid identity.InvalidInputError
		refused := errors.As(err, &invalid) && invalid.Field == "reference_user_anonymization_oauth_proxy"
		if refused == test.valid {
			t.Fatal(name, err)
		}
	}
}

// A preview without account associations keeps no user-keyed proxy state, so
// it selects the not-applicable consumer; a retaining preview selects the
// applied consumer. Either installs only the acknowledgement history: the
// association table stays operator-owned.
func TestUserAnonymizationOAuthProxyVariant(t *testing.T) {
	if _, status := oauthProxyAnonymizationVariant(false); status != identity.LifecycleAcknowledgementNotApplicable {
		t.Fatal("a preview without associations did not select the not-applicable consumer", status)
	}
	if _, status := oauthProxyAnonymizationVariant(true); status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("a retaining preview did not select the applied consumer", status)
	}
	base := []migrationHistory{{namespace: "identity"}}
	for _, test := range []struct {
		retained   bool
		namespaces []string
	}{
		{false, []string{"identity_social_proxy_user_anonymization"}},
		{true, []string{"identity_social_proxy_user_anonymization"}},
	} {
		stores := StoreSet{state: &storeState{features: &featureState{userAnonymization: &userAnonymizationState{
			oauthProxy: &userAnonymizationOAuthProxyState{schema: "oauth_rp", retained: test.retained}}}}}
		got, err := stores.oauthProxyUserAnonymizationMigrationCatalog(context.Background(), base)
		if err != nil || len(got) != 1+len(test.namespaces) {
			t.Fatal("unexpected proxy anonymization history", test.retained, err, len(got))
		}
		for i, namespace := range test.namespaces {
			if got[1+i].namespace != namespace || got[1+i].guards[0].schema != "oauth_rp" {
				t.Fatal("unexpected proxy anonymization history", test.retained, got[1+i].namespace)
			}
		}
	}
	stores := StoreSet{state: &storeState{features: &featureState{userAnonymization: &userAnonymizationState{}}}}
	if got, err := stores.oauthProxyUserAnonymizationMigrationCatalog(context.Background(), base); err != nil || len(got) != 1 {
		t.Fatal("an uncomposed proxy consumer added history", err)
	}
}

func TestUserAnonymizationOwnerStorageErrorIsTypedUnavailable(t *testing.T) {
	err := error(UserAnonymizationOwnerStorageError{Consumer: "identity/phone"})
	var storage UserAnonymizationOwnerStorageError
	if !errors.As(err, &storage) || storage.Consumer != "identity/phone" || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("owner storage refusal lost its type or class", err)
	}
}

// A composed WebAuthn store requires the webauthn worker, and the worker
// without a WebAuthn store is refused.
func TestUserAnonymizationRequiresWebAuthnWorkerWithItsStore(t *testing.T) {
	keys := &UserAnonymizationWebAuthnConfig{}
	for _, test := range []struct {
		name     string
		passkey  *PasskeyConfiguration
		security *SecurityKeyConfiguration
		webauthn *UserAnonymizationWebAuthnConfig
		valid    bool
	}{
		{"neither", nil, nil, nil, true},
		{"passkey with worker", &PasskeyConfiguration{}, nil, keys, true},
		{"security keys with worker", nil, &SecurityKeyConfiguration{}, keys, true},
		{"passkey without worker", &PasskeyConfiguration{}, nil, nil, false},
		{"security keys without worker", nil, &SecurityKeyConfiguration{}, nil, false},
		{"worker without a store", nil, nil, keys, false},
	} {
		err := validateUserAnonymizationSelection(StoreConfiguration{Passkey: test.passkey, SecurityKeys: test.security, UserAnonymization: &UserAnonymizationConfiguration{WebAuthn: test.webauthn}})
		var invalid identity.InvalidInputError
		if test.valid && err != nil && errors.As(err, &invalid) && invalid.Field == "reference_user_anonymization_webauthn" || !test.valid && (!errors.As(err, &invalid) || invalid.Field != "reference_user_anonymization_webauthn") {
			t.Fatal("webauthn worker selection", test.name, err)
		}
	}
}

// A composed passkey store requires the passkey worker, and the worker
// without a passkey store is refused.
func TestUserAnonymizationRequiresPasskeyWorkerWithItsStore(t *testing.T) {
	webauthn, keys := &UserAnonymizationWebAuthnConfig{}, &UserAnonymizationPasskeyConfig{}
	for _, test := range []struct {
		name    string
		passkey *PasskeyConfiguration
		worker  *UserAnonymizationPasskeyConfig
		valid   bool
	}{
		{"neither", nil, nil, true},
		{"passkey with worker", &PasskeyConfiguration{}, keys, true},
		{"passkey without worker", &PasskeyConfiguration{}, nil, false},
		{"worker without a store", nil, keys, false},
	} {
		n := &UserAnonymizationConfiguration{Passkey: test.worker}
		if test.passkey != nil {
			n.WebAuthn = webauthn
		}
		err := validateUserAnonymizationSelection(StoreConfiguration{Passkey: test.passkey, UserAnonymization: n})
		var invalid identity.InvalidInputError
		if test.valid && err != nil && errors.As(err, &invalid) && invalid.Field == "reference_user_anonymization_passkey" || !test.valid && (!errors.As(err, &invalid) || invalid.Field != "reference_user_anonymization_passkey") {
			t.Fatal("passkey worker selection", test.name, err)
		}
	}
}

// The One Tap anonymization history follows the kernel cascade it references,
// in its own namespace, only when the consumer is composed.
func TestOneTapUserAnonymizationMigrationCatalog(t *testing.T) {
	base := []migrationHistory{{namespace: "identity"}}
	for _, state := range []*userAnonymizationState{nil, {}} {
		stores := StoreSet{state: &storeState{features: &featureState{userAnonymization: state}}}
		if got, err := stores.oneTapUserAnonymizationMigrationCatalog(context.Background(), base); err != nil || len(got) != 1 {
			t.Fatal("an uncomposed consumer added history", err)
		}
	}
	stores := StoreSet{state: &storeState{features: &featureState{userAnonymization: &userAnonymizationState{oneTapSchema: "onetap_oauth", oneTap: &oauthpg.OneTapUserAnonymization{}}}}}
	got, err := stores.oneTapUserAnonymizationMigrationCatalog(context.Background(), base)
	if err != nil || len(got) != 3 {
		t.Fatal("the composed consumer did not add its histories", err)
	}
	h := got[1]
	if h.namespace != "identity_onetap_user_anonymization" || len(h.history) != 1 || h.owners[1] != "identity/oauth/postgres" || h.nativeOnly ||
		h.history[0].TransactionMode() != migrations.TransactionModeDefault ||
		len(h.guards) != 1 || h.guards[0].schema != "onetap_oauth" || h.guards[0].tables[0] != "onetap_user_anonymize_acknowledgements" {
		t.Fatal("unexpected One Tap anonymization history", h.namespace, len(h.history), h.owners, h.guards)
	}
	// The grants keep their rows, so the user index is a separate native-only
	// concurrent history that never blocks One Tap starts or callbacks.
	i := got[2]
	if i.namespace != UserAnonymizationOneTapIndexNamespace || len(i.history) != 1 || i.owners[1] != "identity/oauth/postgres" ||
		!i.nativeOnly || !i.nativeAfterReference || i.history[0].TransactionMode() != migrations.TransactionModeNone ||
		len(i.guards) != 1 || i.guards[0].schema != "onetap_oauth" || i.guards[0].tables[0] != "onetap_callback_grants_origin_user" {
		t.Fatal("unexpected One Tap anonymization index history", i.namespace, len(i.history), i.owners, i.guards)
	}
}

// User anonymization with One Tap must compose the One Tap worker, and the
// worker needs One Tap.
func TestUserAnonymizationOneTapCompleteness(t *testing.T) {
	for _, tc := range []struct {
		name           string
		onetap, worker bool
		ok             bool
	}{{"neither", false, false, true}, {"both", true, true, true}, {"One Tap without worker", true, false, false}, {"worker without One Tap", false, true, false}} {
		c := StoreConfiguration{UserAnonymization: &UserAnonymizationConfiguration{}}
		if tc.onetap {
			c.OneTap = &OneTapConfiguration{}
		}
		if tc.worker {
			c.UserAnonymization.OneTap = &UserAnonymizationOneTapConfig{}
		}
		err := validateUserAnonymizationOneTap(c)
		if (err == nil) != tc.ok {
			t.Fatal(tc.name, err)
		}
	}
}

// Settlement reads the export object cut, so a graph composing it takes the
// whole export history in the archive namespace; anonymization without
// settlement keeps only the fence.
func TestUserAnonymizationSettlementSelectsExportHistory(t *testing.T) {
	kernelHistory, err := (kernel.MigrationSource{}).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	base := []migrationHistory{{namespace: "identity", history: kernelHistory}}
	archive := func(n *userAnonymizationState) migrationHistory {
		t.Helper()
		stores := StoreSet{state: &storeState{features: &featureState{userAnonymization: n}}}
		got, err := stores.privacyArchiveHoldMigrationCatalog(context.Background(), base)
		if err != nil || len(got) != 2 || got[1].namespace != "identity_privacy_archive" {
			t.Fatal("unexpected archive history", err, len(got))
		}
		return got[1]
	}
	fence := archive(&userAnonymizationState{})
	full := archive(&userAnonymizationState{settlement: &kernel.UserAnonymizeSettlementService{}})
	if len(fence.history) != 1 || len(full.history) <= len(fence.history) {
		t.Fatal("settlement did not extend the fence with the export history", len(fence.history), len(full.history))
	}
	if full.history[0].Version() != fence.history[0].Version() || full.history[0].UpSQL() != fence.history[0].UpSQL() {
		t.Fatal("the export history rewrote the landed fence step")
	}
	tables := false
	for _, g := range full.guards {
		tables = tables || slices.Contains(g.tables, "privacy_export_objects")
	}
	if !tables {
		t.Fatal("export object table is not guarded")
	}
}
