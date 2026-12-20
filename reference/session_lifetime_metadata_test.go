package reference

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

func TestSessionLifetimeMetadataReportsRetainedOwnerConfigurations(t *testing.T) {
	// An ordinary pre-auth browser choice would cap these durations when
	// resolved. Metadata must preserve the configured values before capping.
	preAuthConfig := &HTTPPreAuthConfiguration{Lifetime: session.LifetimeConfig{
		Default: session.BrowserSession, AbsoluteTTL: 72 * time.Hour,
		IdleTTL: 36 * time.Hour, RefreshAfter: 30 * time.Hour, FreshFor: 22 * time.Hour,
	}}
	preAuth, err := composePreAuthHTTP(StoreConfiguration{
		HTTPPreAuth: preAuthConfig, HTTPRate: &HTTPRateConfiguration{},
		OTP: &OTPSendConfiguration{PreAuth: &OTPPreAuthConfiguration{FlowTTL: 5 * time.Minute}},
	})
	if err != nil {
		t.Fatal(err)
	}
	samlConfig := HTTPEnterpriseSAMLConfiguration{Lifetime: session.LifetimeConfig{
		Default: session.PersistentSession, AbsoluteTTL: 48*time.Hour + time.Nanosecond,
		IdleTTL: 12 * time.Hour, RefreshAfter: 6 * time.Hour, FreshFor: time.Hour,
	}}
	// Model the independent retained SAML configuration without constructing
	// its native issuer or any service dependencies.
	state := &storeState{features: &featureState{
		httpPreAuth: preAuth, enterpriseSAML: &enterpriseSAMLState{http: new(samlConfig)},
	}}
	stores := StoreSet{state: state}
	wantPreAuth := SessionLifetimeMetadata{RememberDefault: false, AbsoluteTTL: 72 * time.Hour,
		IdleTTL: 36 * time.Hour, RefreshAfter: 30 * time.Hour, FreshFor: 22 * time.Hour}
	wantSAML := SessionLifetimeMetadata{RememberDefault: true, AbsoluteTTL: 48*time.Hour + time.Nanosecond,
		IdleTTL: 12 * time.Hour, RefreshAfter: 6 * time.Hour, FreshFor: time.Hour}

	gotPreAuth, present := stores.HTTPPreAuthSessionLifetimeMetadata()
	if !present || gotPreAuth != wantPreAuth {
		t.Fatalf("pre-auth = %+v, present=%t, want %+v", gotPreAuth, present, wantPreAuth)
	}
	gotSAML, present := stores.HTTPEnterpriseSAMLSessionLifetimeMetadata()
	if !present || gotSAML != wantSAML {
		t.Fatalf("SAML = %+v, present=%t, want %+v", gotSAML, present, wantSAML)
	}

	for _, metadata := range []SessionLifetimeMetadata{gotPreAuth, gotSAML} {
		payload, err := json.Marshal(metadata)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(payload, &fields); err != nil || len(fields) != 5 {
			t.Fatal("metadata must expose exactly five scalar fields")
		}
		for _, field := range []string{"RememberDefault", "AbsoluteTTL", "IdleTTL", "RefreshAfter", "FreshFor"} {
			if _, present := fields[field]; !present {
				t.Fatalf("missing scalar field %s", field)
			}
		}
	}

	preAuthConfig.Lifetime.AbsoluteTTL = time.Hour
	samlConfig.Lifetime.AbsoluteTTL = time.Hour
	gotPreAuth.AbsoluteTTL = time.Hour
	gotSAML.RememberDefault = false
	state.mu.Lock()
	state.closed = true
	state.mu.Unlock()
	if next, present := stores.HTTPPreAuthSessionLifetimeMetadata(); !present || next != wantPreAuth {
		t.Fatal("pre-auth metadata changed after input or result mutation or graph closure")
	}
	if next, present := stores.HTTPEnterpriseSAMLSessionLifetimeMetadata(); !present || next != wantSAML {
		t.Fatal("SAML metadata changed after input or result mutation or graph closure")
	}
}

func TestSessionLifetimeMetadataDistinguishesSelectedOwners(t *testing.T) {
	valid := session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour,
		IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute}
	wantSAML := SessionLifetimeMetadata{RememberDefault: false, AbsoluteTTL: valid.AbsoluteTTL,
		IdleTTL: valid.IdleTTL, RefreshAfter: valid.RefreshAfter, FreshFor: valid.FreshFor}
	persistent := valid
	persistent.Default = session.PersistentSession
	wantPreAuth := wantSAML
	wantPreAuth.RememberDefault = true
	invalidDefault := valid
	invalidDefault.Default = session.RememberDefault
	invalidDuration := valid
	invalidDuration.FreshFor = 24*time.Hour + time.Nanosecond
	for _, tc := range []struct {
		name          string
		stores        StoreSet
		preAuth, saml bool
	}{
		{name: "zero graph"},
		{name: "incomplete graph", stores: StoreSet{state: &storeState{}}},
		{name: "native-only graph", stores: StoreSet{state: &storeState{features: &featureState{
			session: &sessionState{}, enterpriseSAML: &enterpriseSAMLState{},
		}}}},
		{name: "pre-auth only", stores: StoreSet{state: &storeState{features: &featureState{
			httpPreAuth: &preAuthHTTPState{lifetime: persistent},
		}}}, preAuth: true},
		{name: "SAML only", stores: StoreSet{state: &storeState{features: &featureState{
			enterpriseSAML: &enterpriseSAMLState{http: &HTTPEnterpriseSAMLConfiguration{Lifetime: valid}},
		}}}, saml: true},
		{name: "invalid SAML policy", stores: StoreSet{state: &storeState{features: &featureState{
			httpPreAuth:    &preAuthHTTPState{lifetime: persistent},
			enterpriseSAML: &enterpriseSAMLState{http: &HTTPEnterpriseSAMLConfiguration{Lifetime: invalidDuration}},
		}}}, preAuth: true},
		{name: "invalid pre-auth policy", stores: StoreSet{state: &storeState{features: &featureState{
			httpPreAuth:    &preAuthHTTPState{lifetime: invalidDefault},
			enterpriseSAML: &enterpriseSAMLState{http: &HTTPEnterpriseSAMLConfiguration{Lifetime: valid}},
		}}}, saml: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			preAuth, present := tc.stores.HTTPPreAuthSessionLifetimeMetadata()
			if present != tc.preAuth || (present && preAuth != wantPreAuth) || (!present && preAuth != (SessionLifetimeMetadata{})) {
				t.Fatalf("unexpected pre-auth metadata %+v, present=%t", preAuth, present)
			}
			saml, present := tc.stores.HTTPEnterpriseSAMLSessionLifetimeMetadata()
			if present != tc.saml || (present && saml != wantSAML) || (!present && saml != (SessionLifetimeMetadata{})) {
				t.Fatalf("unexpected SAML metadata %+v, present=%t", saml, present)
			}
		})
	}
}
