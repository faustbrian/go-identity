package reference

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	ratepg "github.com/faustbrian/go-rate-limit/v2/postgres"
)

func TestReferenceBearerIssuanceRequiresExplicitNativeOwners(t *testing.T) {
	if got, err := composeSessionBearerIssuance(StoreConfiguration{}, ReferenceDependencies{}, nil, nil); got != nil || err != nil {
		t.Fatal("an absent bearer issuance selection changed ordinary composition", err)
	}
	c := StoreConfiguration{HTTPSession: &HTTPSessionConfiguration{BearerIssuance: &HTTPSessionBearerIssuanceConfiguration{}}}
	if got, err := composeSessionBearerIssuance(c, ReferenceDependencies{}, nil, nil); got != nil || err == nil {
		t.Fatal("incomplete selection exposed bearer issuance authority")
	}
}

func TestReferenceBearerIssuanceRetainsAtomicHTTPAdmissionHistory(t *testing.T) {
	for _, variant := range []struct {
		name, historySchema string
		selected, want      bool
	}{
		{name: "ordinary"},
		{name: "bearer-only", historySchema: "session_store", selected: true, want: true},
		{name: "disabled-with-retained-history", historySchema: "session_store", want: true},
	} {
		t.Run(variant.name, func(t *testing.T) {
			features := &featureState{
				migrations: featureMigrationConfig{otpSchema: "otp_store", sessionSchema: "session_store", global: "deployment"},
				session:    &sessionState{bearerIssuanceHistorySchema: variant.historySchema},
			}
			if variant.selected {
				features.sessionBearerIssuance = &sessionBearerIssuanceState{}
			}
			stores := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, httpRate: &httpRateState{}, features: features}}
			catalog, err := stores.baseMigrationCatalog(t.Context())
			if err != nil {
				t.Fatal("load the selected migration catalog", err)
			}
			atomicVersion := ratepg.AtomicSchemaMigration().Version
			for _, history := range catalog {
				if history.namespace != "identity_http_rate" {
					continue
				}
				guarded := false
				for _, guard := range history.guards {
					if uint64(guard.version) == uint64(atomicVersion) && guard.schema == "public" && slices.Contains(guard.tables, "rate_limit_atomic_commands") {
						guarded = true
					}
				}
				for _, step := range history.history {
					if uint64(step.Version()) == uint64(atomicVersion) {
						if !variant.want || !guarded {
							t.Fatal("atomic HTTP admission migration unexpectedly selected or missing its startup guard")
						}
						return
					}
				}
				if variant.want || guarded {
					t.Fatal("bearer issuance did not retain the required atomic HTTP admission migration")
				}
				return
			}
			t.Fatal("the base HTTP rate history is missing")
		})
	}
}

func TestReferenceBearerIssuanceRequiresDistinctSameTenantHosts(t *testing.T) {
	network := bearerIssuanceTestNetwork()
	for _, variant := range []struct {
		target identityhttp.Origin
		allow  bool
	}{{"https://target.example", true}, {"https://source.example", false}, {"https://source.example:444", false}, {"https://other.example", false}, {"https://missing.example", false}, {"http://target.example", false}} {
		if got := bearerIssuanceOriginPairAllowed(network, "https://source.example", variant.target); got != variant.allow {
			t.Fatal("selected bearer target must be an exact separate HTTPS host in the same tenant", variant.target)
		}
	}
}

func TestReferenceBearerGetUsesOnlyItsTrustedTarget(t *testing.T) {
	ordinary := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) })
	bearer := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	h, err := selectBearerIssuanceGet(bearerIssuanceTestNetwork(), "https://target.example", ordinary, bearer)
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []struct {
		url       string
		forwarded string
		status    int
	}{{"https://source.example/v1/session/get", "", http.StatusAccepted}, {"https://target.example/v1/session/get", "", http.StatusNoContent}, {"https://target.example:444/v1/session/get", "", http.StatusAccepted}, {"https://missing.example/v1/session/get", "", http.StatusMisdirectedRequest}, {"https://source.example/v1/session/get", "host=target.example;proto=https", http.StatusAccepted}} {
		r := httptest.NewRequest(http.MethodGet, variant.url, nil)
		r.URL.Scheme, r.URL.Host = "", ""
		r.RequestURI = r.URL.RequestURI()
		r.RemoteAddr = "198.51.100.10:1234"
		if variant.forwarded != "" {
			r.Header.Set("Forwarded", variant.forwarded)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != variant.status {
			t.Fatal("read selection departed from the exact trusted deployment target", variant.url, w.Code)
		}
	}
}

func TestReferenceBearerIssueMountUsesOnlyItsExactDeploymentOrigin(t *testing.T) {
	selected := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	h, err := guardBearerIssuanceOrigin(bearerIssuanceTestNetwork(), "https://target.example", selected)
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []struct {
		url    string
		status int
	}{{"https://target.example/v1/session/bearer-issue", http.StatusNoContent}, {"https://source.example/v1/session/bearer-issue", http.StatusMisdirectedRequest}, {"https://target.example:444/v1/session/bearer-issue", http.StatusMisdirectedRequest}} {
		r := httptest.NewRequest(http.MethodPost, variant.url, nil)
		r.URL.Scheme, r.URL.Host = "", ""
		r.RequestURI = r.URL.RequestURI()
		r.RemoteAddr = "198.51.100.10:1234"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != variant.status {
			t.Fatal("issuance mount did not retain its exact deployment origin", variant.url, w.Code)
		}
	}
}

func bearerIssuanceTestNetwork() identityhttp.NetworkConfig {
	return identityhttp.NetworkConfig{
		Limits:               identityhttp.Limits{MaximumHeaderBytes: 8192, MaximumURLBytes: 1024, MaximumBodyBytes: 8192, MaximumDecodedBytes: 8192, MaximumFields: 32, MaximumDepth: 4},
		MaximumForwardedHops: 1,
		TenantHosts:          []identityhttp.TenantHost{{Host: "source.example", TenantID: "tenant-a"}, {Host: "target.example", TenantID: "tenant-a"}, {Host: "other.example", TenantID: "tenant-b"}},
	}
}
