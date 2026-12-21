package reference

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	magicpg "github.com/faustbrian/go-identity/magiclink/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

type magicLinkOriginalPolicy struct{ version uint64 }

func (p *magicLinkOriginalPolicy) Decide(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
	return authorization.Decision{Outcome: authorization.Deny, Revision: authorization.Revision(p.version)}, nil
}

func TestMagicLinkOriginalRequestsKeepGraphOwnership(t *testing.T) {
	authority := &magicLinkOriginalPolicy{version: 9}
	policy := kernel.CommandQueryPolicy{Authorization: authority, PolicyVersion: 9}
	otp := &OTPSendConfiguration{Timeout: 3 * time.Second, ProviderVersion: 1, RequestKeys: kernel.RequestKeyConfig{Policy: policy}}
	otp.Store.GlobalAuthorityID, otp.Store.PreAuth.Schema = "deployment", "sessions"
	original := magicpg.RequestConfig{MaximumDuration: time.Second, GlobalAuthorityID: "deployment", Session: sessionpg.Config{Schema: "sessions", MaximumDuration: time.Second},
		Coordinator: kernel.CoordinatorConfig{MaximumDuration: time.Second, QueryPolicy: &policy, AdmissionPolicy: &policy}, RequestKeys: kernel.RequestKeyConfig{Policy: policy},
		Delivery: magicpg.RequestDeliveryConfig{ProviderVersion: 1}}
	if err := validateMagicLinkRequestProfile(original, otp); err != nil {
		t.Fatal("original profile could not use the current graph owners", err)
	}
	for name, change := range map[string]func(*magicpg.RequestConfig){
		"foreign policy": func(c *magicpg.RequestConfig) {
			foreign := policy
			foreign.Authorization = &magicLinkOriginalPolicy{version: 9}
			c.Coordinator.QueryPolicy = &foreign
		},
		"stale revision":     func(c *magicpg.RequestConfig) { c.RequestKeys.Policy.PolicyVersion-- },
		"foreign session":    func(c *magicpg.RequestConfig) { c.Session.Schema = "foreign" },
		"foreign deployment": func(c *magicpg.RequestConfig) { c.GlobalAuthorityID = "foreign" },
		"foreign delivery":   func(c *magicpg.RequestConfig) { c.Delivery.Owner = &deliverypg.Contributor{} },
		"foreign provider":   func(c *magicpg.RequestConfig) { c.Delivery.ProviderVersion++ },
		"unbounded original": func(c *magicpg.RequestConfig) { c.MaximumDuration = 4 * time.Second },
	} {
		t.Run(name, func(t *testing.T) {
			changed := original
			change(&changed)
			if err := validateMagicLinkRequestProfile(changed, otp); err == nil {
				t.Fatal("retained original introduced a second graph authority")
			}
		})
	}
}

func TestMagicLinkOriginalRequestsPreserveInstalledSignupHistory(t *testing.T) {
	original := magicpg.RequestConfig{Signup: &magicpg.SignupConfig{}}
	selected := &MagicLinkConfiguration{Request: original}
	catalog := func(profile *MagicLinkConfiguration) []migrationHistory {
		t.Helper()
		c := featureMigrationConfig{otpSchema: "otp_store", sessionSchema: "session_store", signinSchema: "session_store", magicSessionSchema: "session_store", global: "deployment", magicSignup: profile.retainsSignupHistory()}
		stores := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, features: &featureState{migrations: c, magicRequest: &magicpg.RequestService{}, magicConsume: &magicpg.ConsumeService{}}}}
		history, err := stores.migrationCatalog(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return history
	}
	before := catalog(selected)
	selected.Request.Signup = nil
	selected.OriginalRequests = []magicpg.RequestConfig{original}
	if after := catalog(selected); !reflect.DeepEqual(before, after) {
		t.Fatal("disabling signup with an explicit original rewrote installed history")
	}
	selected.OriginalRequests = nil
	if ordinary := catalog(selected); reflect.DeepEqual(before, ordinary) {
		t.Fatal("default graph silently selected historical signup")
	}
}
