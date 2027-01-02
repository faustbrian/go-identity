package passkeyhttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	passkey "github.com/faustbrian/go-passkey"
	webauthn "github.com/faustbrian/go-webauthn"
)

// Fresh registration options are delivered only for a genuine creation
// ceremony bound to this command, tenant, user and origin.
func TestRegistrationOptionsDeliversOnlyAGenuineFreshCeremony(t *testing.T) {
	const id = identity.CommandID("AAAAAAAAAAAAAAAAAAAAAw")
	for name, tc := range map[string]struct {
		context *webauthn.CeremonyContext
		status  int
	}{
		"fresh original": {&webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "original"}, 200},
		"other user":     {&webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-b", ActorID: "user-b", CorrelationID: "original"}, 503},
		"other command":  {&webauthn.CeremonyContext{CommandID: "AAAAAAAAAAAAAAAAAAAABQ", TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "original"}, 503},
		"other tenant":   {&webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-b", UserID: "user-a", ActorID: "user-a", CorrelationID: "original"}, 503},
		"other origin":   {&webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "origin"}, 503},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, _, cookie, device, csrf := scriptedRegistrationFixture(t)
			now := c.Now()
			c.Now = func() time.Time { return now }
			receipt := registrationOptionsReceipt(t)
			origin := "https://tenant.example"
			if tc.context.CorrelationID == "origin" {
				origin = "https://login.tenant.example"
			}
			out := passkey.KeyedRegistrationOptionsResult{CommandID: id, Receipt: receipt, Options: protocolRegistrationFor(t, now, *tc.context, false, origin)}
			owner.options = &out
			h, err := NewRegistrationOptionsHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, registrationRequest("register-options", registrationOptionsWire, cookie, device, csrf))
			var response optionsResponse
			if w.Code != tc.status {
				t.Fatal("registration options delivered the wrong outcome", w.Code, w.Body.String())
			}
			if tc.status == http.StatusOK && (json.Unmarshal(w.Body.Bytes(), &response) != nil || response.Replayed || len(response.Options) == 0) {
				t.Fatal("fresh registration options were not delivered", w.Body.String())
			}
		})
	}
}

// Fresh signin options are delivered only for a genuine anonymous ceremony
// bound to this command, tenant, flow and origin.
func TestSigninOptionsDeliversOnlyAGenuineFreshCeremony(t *testing.T) {
	const id = identity.CommandID("AAAAAAAAAAAAAAAAAAAAAw")
	for name, tc := range map[string]struct {
		context webauthn.CeremonyContext
		status  int
	}{
		"fresh original": {webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", AnonymousFlowID: "AAAAAAAAAAAAAAAAAAAAAQ", ActorID: "service-a", CorrelationID: "original"}, 200},
		"other flow":     {webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", AnonymousFlowID: "AAAAAAAAAAAAAAAAAAAAAg", ActorID: "service-a", CorrelationID: "original"}, 503},
		"user subject":   {webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "original"}, 503},
		"other command":  {webauthn.CeremonyContext{CommandID: "AAAAAAAAAAAAAAAAAAAABQ", TenantID: "tenant-a", AnonymousFlowID: "AAAAAAAAAAAAAAAAAAAAAQ", ActorID: "service-a", CorrelationID: "original"}, 503},
		"other tenant":   {webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-b", AnonymousFlowID: "AAAAAAAAAAAAAAAAAAAAAQ", ActorID: "service-a", CorrelationID: "original"}, 503},
		"other origin":   {webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", AnonymousFlowID: "AAAAAAAAAAAAAAAAAAAAAQ", ActorID: "service-a", CorrelationID: "origin"}, 503},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, flow, device := scriptedSigninFixture(t)
			now := c.Now()
			c.Now = func() time.Time { return now }
			receipt := signinOptionsReceipt(t)
			origin := "https://tenant.example"
			if tc.context.CorrelationID == "origin" {
				origin = "https://login.tenant.example"
			}
			out := passkey.KeyedAssertionOptionsResult{CommandID: id, Receipt: receipt, Options: protocolAssertionFor(t, now, tc.context, origin)}
			owner.options = &out
			h, err := NewSigninOptionsHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, signinRequest("signin-options", signinIdentifiedWire, flow, device))
			var response optionsResponse
			if w.Code != tc.status {
				t.Fatal("signin options delivered the wrong outcome", w.Code, w.Body.String())
			}
			if tc.status == http.StatusOK && (json.Unmarshal(w.Body.Bytes(), &response) != nil || response.Replayed || len(response.Options) == 0) {
				t.Fatal("fresh signin options were not delivered", w.Body.String())
			}
		})
	}
}

// Enrollment options deliver a fresh assertion (one allowed key) or a fresh
// resident-key creation within its ceiling, and a replay only without any
// ceremony or ceiling.
func TestSessionEnrollmentOptionsDeliversOnlyGenuineFreshCeremonies(t *testing.T) {
	const id = identity.CommandID("AAAAAAAAAAAAAAAAAAAAAw")
	user := webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "original"}
	for name, tc := range map[string]struct {
		registration bool
		replayed     bool
		ceremony     bool
		residentKey  bool
		ceiling      time.Duration
		tenant       identity.TenantID
		origin       string
		twoKeys      bool
		status       int
	}{
		"fresh assertion":                    {ceremony: true, status: 200},
		"replayed assertion":                 {replayed: true, status: 200},
		"replay with ceremony":               {replayed: true, ceremony: true, status: 503},
		"fresh assertion no ceremony":        {status: 503},
		"fresh registration":                 {registration: true, ceremony: true, residentKey: true, ceiling: time.Minute, status: 200},
		"registration no resident":           {registration: true, ceremony: true, ceiling: time.Minute, status: 503},
		"registration no ceiling":            {registration: true, ceremony: true, residentKey: true, status: 503},
		"registration past ceiling":          {registration: true, ceremony: true, residentKey: true, ceiling: -time.Second, status: 503},
		"replayed registration with ceiling": {registration: true, replayed: true, ceiling: time.Minute, status: 503},
		"assertion other tenant":             {ceremony: true, tenant: "tenant-b", status: 503},
		"assertion two allowed keys":         {ceremony: true, twoKeys: true, status: 503},
		"registration other tenant":          {registration: true, ceremony: true, residentKey: true, ceiling: time.Minute, tenant: "tenant-b", status: 503},
		"registration other origin":          {registration: true, ceremony: true, residentKey: true, ceiling: time.Minute, origin: "https://login.tenant.example", status: 503},
		"assertion other origin":             {ceremony: true, origin: "https://login.tenant.example", status: 503},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, _, cookie, csrf := sessionEnrollmentFixture(t)
			now := c.Now()
			c.Now = func() time.Time { return now }
			owner.err = nil
			stage, wire := 0, enrollmentAssertionWire
			if tc.registration {
				stage, wire = 1, enrollmentRegistrationWire
			}
			receipt := enrollmentObservation(t, stage, identity.CommitOutcomeCommitted)
			if tc.registration {
				owner.registrationResult = passkey.KeyedRegistrationOptionsResult{CommandID: id, Receipt: receipt, Replayed: tc.replayed}
				if tc.ceremony {
					ceremony, origin := user, "https://tenant.example"
					if tc.tenant != "" {
						ceremony.TenantID = tc.tenant
					}
					if tc.origin != "" {
						origin = tc.origin
					}
					owner.registrationResult.Options = protocolRegistrationFor(t, now, ceremony, tc.residentKey, origin)
				}
				if tc.ceiling != 0 {
					owner.ceiling = now.Add(tc.ceiling)
				}
			} else {
				owner.assertionResult = passkey.KeyedAssertionOptionsResult{CommandID: id, Receipt: receipt, Replayed: tc.replayed}
				if tc.ceremony {
					ceremony, origin := user, "https://tenant.example"
					if tc.tenant != "" {
						ceremony.TenantID = tc.tenant
					}
					if tc.origin != "" {
						origin = tc.origin
					}
					allowed := [][]byte{{6}}
					if tc.twoKeys {
						allowed = [][]byte{{6}, {7}}
					}
					owner.assertionResult.Options = protocolAssertionAllowing(t, now, ceremony, origin, allowed)
				}
			}
			h, err := NewSessionEnrollmentOptionsHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, enrollmentRequest("register-options", wire, cookie, csrf))
			var response optionsResponse
			if w.Code != tc.status {
				t.Fatal("session enrollment options delivered the wrong outcome", w.Code, w.Body.String())
			}
			if tc.status == http.StatusOK && (json.Unmarshal(w.Body.Bytes(), &response) != nil || response.Replayed != tc.replayed || (len(response.Options) == 0) == tc.ceremony) {
				t.Fatal("enrollment options were not delivered exactly", w.Body.String())
			}
		})
	}
}

// Enrollment completion reaches native registration only with this user's
// own five-minute source, and delivers only the exact new credential.
func TestSessionEnrollmentVerifyRefusesForeignSourcesAndCredentials(t *testing.T) {
	const id = identity.CommandID("AAAAAAAAAAAAAAAAAAAAAw")
	original := passkey.CeremonyRateSource{CeremonyID: "AAAAAAAAAAAAAAAAAAAAAg", Kind: passkey.RateSourceUser, UserID: "user-a", Lifetime: 5 * time.Minute}
	for name, tc := range map[string]struct {
		source      func(*passkey.CeremonyRateSource)
		credential  func(*passkey.CredentialMetadata)
		status      int
		completions int
	}{
		"registered":       {status: 200, completions: 1},
		"anonymous source": {source: func(s *passkey.CeremonyRateSource) { s.Kind = passkey.RateSourceAnonymousFlow }, status: 503},
		"other user":       {source: func(s *passkey.CeremonyRateSource) { s.UserID = "user-b" }, status: 503},
		"other ceremony":   {source: func(s *passkey.CeremonyRateSource) { s.CeremonyID = "AAAAAAAAAAAAAAAAAAAABA" }, status: 503},
		"identifier":       {source: func(s *passkey.CeremonyRateSource) { s.Identifier = "person@example.invalid" }, status: 503},
		"anonymous flow":   {source: func(s *passkey.CeremonyRateSource) { s.AnonymousFlowID = "flow" }, status: 503},
		"other lifetime":   {source: func(s *passkey.CeremonyRateSource) { s.Lifetime = time.Minute }, status: 503},
		"other reference":  {credential: func(m *passkey.CredentialMetadata) { m.ReferenceID = "AAAAAAAAAAAAAAAAAAAABA" }, status: 503, completions: 1},
		"other version":    {credential: func(m *passkey.CredentialMetadata) { m.Version = 2 }, status: 503, completions: 1},
		"inactive":         {credential: func(m *passkey.CredentialMetadata) { m.State = "disabled" }, status: 503, completions: 1},
		"other label":      {credential: func(m *passkey.CredentialMetadata) { m.Label = "Other key" }, status: 503, completions: 1},
		"no creation time": {credential: func(m *passkey.CredentialMetadata) { m.CreatedAt = time.Time{} }, status: 503, completions: 1},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, _, cookie, csrf := sessionEnrollmentFixture(t)
			owner.err, owner.sourceErr = nil, nil
			owner.source = original
			if tc.source != nil {
				tc.source(&owner.source)
			}
			used := c.Now().Add(-30 * time.Second)
			credential := passkey.CredentialMetadata{ReferenceID: string(id), Version: 1, State: "active", Label: "Additional key", AAGUID: [16]byte{3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3}, BackupEligible: true, BackupState: false, CreatedAt: c.Now().Add(-time.Minute), LastUsedAt: &used}
			if tc.credential != nil {
				tc.credential(&credential)
			}
			receipt := enrollmentObservation(t, 2, identity.CommitOutcomeCommitted)
			owner.result = passkey.NewSessionEnrollmentResult(passkey.SessionEnrollmentResultSpec{CommandID: id, Outcome: identity.CommitOutcomeCommitted, Receipt: receipt, Credential: &credential})
			h, err := NewSessionEnrollmentVerifyHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, enrollmentRequest("register-verify", enrollmentCompleteWire, cookie, csrf))
			if w.Code != tc.status || owner.completions != tc.completions {
				t.Fatal("session enrollment completion delivered the wrong outcome", w.Code, owner.completions, w.Body.String())
			}
			if tc.status != http.StatusOK {
				return
			}
			var out SessionEnrollmentResponse
			if json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Registered || out.CommandID != id || out.CommitOutcome != "committed" || out.Replayed || out.Credential == nil {
				t.Fatal("the enrollment was not delivered exactly", w.Body.String())
			}
			got := *out.Credential
			if got.ReferenceID != credential.ReferenceID || got.Version != credential.Version || got.State != credential.State || got.Label != credential.Label || got.AAGUID != credential.AAGUID || got.BackupEligible != credential.BackupEligible || got.BackupState != credential.BackupState || !got.CreatedAt.Equal(credential.CreatedAt) || got.LastUsedAt == nil || !got.LastUsedAt.Equal(*credential.LastUsedAt) {
				t.Fatal("a delivered credential field differs from the native one", got, credential)
			}
		})
	}
}

// Fresh session deletion options are delivered only for a genuine ceremony
// of this tenant and origin.
func TestSessionDeletionOptionsRefusesForeignTenantAndOrigin(t *testing.T) {
	const id = identity.CommandID("AAAAAAAAAAAAAAAAAAAABA")
	for name, tc := range map[string]struct {
		tenant identity.TenantID
		origin string
		status int
	}{
		"original":     {"tenant-a", "https://tenant.example", 200},
		"other tenant": {"tenant-b", "https://tenant.example", 503},
		"other origin": {"tenant-a", "https://login.tenant.example", 503},
	} {
		t.Run(name, func(t *testing.T) {
			c, owner, _, _, cookie, csrf := sessionDeletionFixture(t)
			now := c.Now()
			c.Now = func() time.Time { return now }
			out := sessionDeletionObservation(t, identity.CommitOutcomeCommitted, true)
			owner.err = nil
			owner.optionsResult = passkey.KeyedAssertionOptionsResult{CommandID: out.CommandID, Receipt: out.Receipt, Options: protocolAssertionFor(t, now, webauthn.CeremonyContext{CommandID: id, TenantID: tc.tenant, UserID: "user-a", ActorID: "user-a", CorrelationID: "original-deletion"}, tc.origin)}
			h, err := NewSessionDeletionHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, deletionRequest(sessionDeletionOptionsWire, cookie, csrf))
			if w.Code != tc.status || owner.options != 1 {
				t.Fatal("session deletion options delivered the wrong outcome", w.Code, w.Body.String())
			}
		})
	}
}
