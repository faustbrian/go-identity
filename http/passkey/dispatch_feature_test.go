package passkeyhttp

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The registration union dispatcher refuses every request that is not a POST
// of a closed JSON object to its own path, before either branch runs.
func TestRegistrationDispatcherRefusesEveryForeignRequest(t *testing.T) {
	c, signup, flow, device := signupFixture(t)
	enrollment, old, _, _, _, _ := registrationFixture(t)
	c.OptionsRate, c.VerificationRate = enrollment.OptionsRate, enrollment.VerificationRate
	h, err := selectedRegistrationHandler(FeatureConfig{Registration: &enrollment, Signup: &c}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := h.(*registrationDispatcher); !ok {
		t.Fatal("the union did not select the dispatcher")
	}
	for name, tc := range map[string]struct {
		body   string
		mutate func(*http.Request)
		status int
	}{
		"other path":     {`{"mode":"signup","flowID":"AAAAAAAAAAAAAAAAAAAAAQ"}`, func(r *http.Request) { r.URL.Path = "/v1/passkey/other" }, 404},
		"escaped path":   {`{"mode":"signup","flowID":"AAAAAAAAAAAAAAAAAAAAAQ"}`, func(r *http.Request) { r.URL.RawPath = "/v1/passkey%2Fregister-options" }, 404},
		"get":            {`{"mode":"signup","flowID":"AAAAAAAAAAAAAAAAAAAAAQ"}`, func(r *http.Request) { r.Method = http.MethodGet }, 405},
		"not json":       {`not json`, nil, 400},
		"not an object":  {`[]`, nil, 400},
		"invalid fields": {`{"mode":"other"}`, nil, 400},
	} {
		t.Run(name, func(t *testing.T) {
			r := signupRequest("register-options", tc.body, flow, device)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || signup.options != 0 || old.options != 0 {
				t.Fatal("a foreign request reached a registration branch", w.Code, w.Body.String())
			}
		})
	}
	wrapped, err := h.(*registrationDispatcher).WithOperationMiddleware(nil)
	if err != nil || wrapped == nil {
		t.Fatal("the dispatcher refused empty middleware", err)
	}
}

// The union refuses both an enrollment pair and any branch whose own
// construction fails.
func TestRegistrationUnionRefusesInvalidBranches(t *testing.T) {
	c, _, _, _ := signupFixture(t)
	enrollment, _, _, _, _, _ := registrationFixture(t)
	session, _, _, _, _ := sessionEnrollmentFixture(t)
	badSignup := c
	badSignup.Now = nil
	badEnrollment := enrollment
	badEnrollment.Now = nil
	badSession := session
	badSession.Now = nil
	for name, selection := range map[string]FeatureConfig{
		"both enrollments":     {Registration: &enrollment, SessionEnrollment: &session},
		"invalid registration": {Registration: &badEnrollment},
		"invalid session":      {SessionEnrollment: &badSession},
		"invalid signup":       {Signup: &badSignup},
	} {
		if h, err := selectedRegistrationHandler(selection, nil, false); h != nil || err == nil {
			t.Fatal("an invalid registration union was accepted", name)
		}
	}
}

// Feature composition refuses every selected owner whose handler cannot be
// built, so no route is ever published for an invalid owner.
func TestFeatureRefusesEveryInvalidSelectedOwner(t *testing.T) {
	signin, _, _, _ := signinFixture(t)
	inventory, _, _, _ := inventoryFixture(t)
	update, _, _, _, _, _ := updateFixture(t)
	sessionUpdate, _, _, _, _, _ := sessionUpdateFixture(t)
	deletion, _, _, _, _ := deletionFixture(t)
	sessionDeletion, _, _, _, _, _ := sessionDeletionFixture(t)
	signin.Now, inventory.Now, update.Now, sessionUpdate.Now, deletion.Now, sessionDeletion.Now = nil, nil, nil, nil, nil, nil
	verifyOnly := signin
	verifyOnly.Now = signinFixtureNow(t)
	verifyOnly.VerificationRate = nil
	for name, selection := range map[string]FeatureConfig{
		"signin":           {Signin: &signin},
		"signin verify":    {Signin: &verifyOnly},
		"inventory":        {Inventory: &inventory},
		"update":           {Update: &update},
		"session update":   {SessionUpdate: &sessionUpdate},
		"delete":           {Delete: &deletion},
		"session deletion": {SessionDeletion: &sessionDeletion},
	} {
		if _, err := NewFeature(selection); err == nil {
			t.Fatal("a feature with an invalid owner was composed", name)
		}
	}
}

func signinFixtureNow(t *testing.T) func() time.Time {
	t.Helper()
	c, _, _, _ := signinFixture(t)
	return c.Now
}
