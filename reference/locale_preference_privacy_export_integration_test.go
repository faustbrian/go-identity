//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

const referenceLocalePreferencePrivacyExportTest = "TestReferencePostgresLocalePreferencePrivacyExport"

// Only core Identity and the genuine i18n journal are selected. The fixture's
// other owner absences do not qualify a full native export or archive delivery.
func TestReferencePostgresLocalePreferencePrivacyExport(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, localePreferences: true, localePreferencesHTTP: true,
	}, true)
}

func configureReferenceLocalePreferencePrivacyExport(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if t.Name() != referenceLocalePreferencePrivacyExportTest {
		return
	}
	if c.OTP == nil || c.PasswordSignup == nil || c.PasswordSignin == nil || c.PasswordVerification == nil || c.Session == nil || c.LocalePreferences == nil || c.HTTPLocalePreferences == nil {
		t.Fatal("locale export requires the original native signup, signin, fresh password proof and locale HTTP graph")
	}
	c.OTP.Coordinator.TrackLifecyclePositions = true
	c.PasswordSignup.Native.Coordinator.TrackLifecyclePositions = true
	c.PasswordSignin.Native.Coordinator.TrackLifecyclePositions = true
	c.PasswordVerification.Native.Coordinator.TrackLifecyclePositions = true
	c.Session.Native.Execution.Coordinator.TrackLifecyclePositions = true
}

func proveReferenceLocalePreferencePrivacyExport(t *testing.T, ctx context.Context, f liveStores,
	features reference.FeatureSet, config reference.StoreConfiguration, client *http.Client, base, origin string,
	subject identity.UserID, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	original := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	if original.user != subject || original.csrf == "" {
		t.Fatal("locale export lost the genuine original password subject")
	}
	request := func(method, body string, actor organizationTestHuman, wantStatus int) map[string]string {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, base+"/v1/i18n/preference", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for _, cookie := range actor.cookies {
			r.AddCookie(cookie)
		}
		if method == http.MethodPut {
			command, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Origin", origin)
			r.Header.Set("X-CSRF-Token", actor.csrf)
			r.Header.Set("Idempotency-Key", string(command))
			r.Header.Set("Content-Type", "application/json")
		}
		res, err := client.Do(r)
		if err != nil {
			t.Fatal("original subject locale HTTP request", err)
		}
		defer res.Body.Close()
		var wire map[string]string
		if res.StatusCode != wantStatus || len(res.Cookies()) != 0 || !strings.Contains(res.Header.Get("Cache-Control"), "no-store") ||
			json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&wire) != nil {
			t.Fatal("locale HTTP request lost its expected private response", method, res.StatusCode)
		}
		return wire
	}
	assertPreference := func(wire map[string]string, locale, version string) {
		t.Helper()
		if len(wire) != 3 || wire["locale"] != locale || wire["version"] != version || wire["noticeVersion"] != "7" {
			t.Fatal("locale HTTP response differs from the original subject's durable preference")
		}
	}
	if absent := request(http.MethodGet, "", original, http.StatusNotFound); absent["error"] != "preference_absent" {
		t.Fatal("the original subject already had a preference before its first authenticated PUT")
	}
	assertPreference(request(http.MethodPut, `{"locale":"fi","expectedVersion":"0","noticeVersion":"7"}`, original, http.StatusOK), "fi", "1")
	assertPreference(request(http.MethodGet, "", original, http.StatusOK), "fi", "1")

	evidence, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{0xec})
	if err != nil {
		t.Fatal(err)
	}
	projections := []kernel.Contributor{kernel.NewIdentityPrivacyExportContributor(), i18npg.NewPreferenceExportCutContributor()}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		if owner != "identity" && owner != "identity/i18n" {
			projections = append(projections, referenceLocalErasureAbsentProjection{owner: owner})
		}
	}
	staged := prepareReferenceStagedPrivacyExport(t, ctx, f, features, config, original, time.Hour,
		"synthetic-registration-password", []identity.PrivacyExportEvidenceKey{evidence}, projections, "identity/i18n")
	lease, valid := staged.Lease.Record()
	if !valid || lease.Job.UserID != subject || staged.Intent.Binding.UserID != subject {
		t.Fatal("native Request/Recover/Claim changed the original locale subject")
	}
	cut, selected := lease.Snapshot.Contributor("identity/i18n")
	if !selected || cut.ProjectionID != identity.PrivacyExportSubjectJournalV1 || cut.Checkpoint.Position != 2 {
		t.Fatal("native admission did not capture the first genuine preference update at journal position two")
	}
	const expected = `{"checkpoint":2,"consentNoticeVersion":7,"locale":"fi","version":1}`
	snapshot := lease.Snapshot.Record()
	want := identity.PrivacyExportFragmentV1{
		ExportID: snapshot.ExportID, TenantID: snapshot.TenantID, SubjectID: snapshot.SubjectID,
		CommandID: snapshot.CommandID, PrivacyEpoch: snapshot.PrivacyEpoch,
		EvidenceKeyVersion: snapshot.EvidenceKeyVersion, SnapshotDigest: snapshot.Digest,
		ContributorID: cut.ContributorID, ContractMajor: cut.ContractMajor, ContractMinor: cut.ContractMinor,
		ProjectionID: cut.ProjectionID, ScopeKeyDigest: cut.ScopeKeyDigest,
		RequestedCheckpoint: cut.Checkpoint, ObservedCheckpoint: cut.Checkpoint,
		SchemaMajor: 1, Classification: identity.PrivacyExportFragmentData,
		ContentLength: uint64(len(expected)), ContentDigest: sha256.Sum256([]byte(expected)),
	}
	readOriginal := func() {
		t.Helper()
		var content bytes.Buffer
		fragment, err := staged.Store.ReadJournal(ctx, staged.Lease, staged.Registry, "identity/i18n", uint64(len(expected)), &content)
		if err != nil || fragment != want || content.String() != expected {
			t.Fatal("held native locale journal changed its exact original cut or closed allowlist", err)
		}
		if err := lease.Snapshot.ValidateFragment(fragment, content.Bytes(), uint64(len(expected))); err != nil {
			t.Fatal("locale fragment failed the original authenticated snapshot", err)
		}
	}
	readOriginal()

	laterCookies, laterCSRF := fresh()
	later := organizationHumanFromSession(t, ctx, sessions, laterCookies, laterCSRF)
	if later.user != subject || later.sessionID == original.sessionID || later.csrf == "" {
		t.Fatal("later locale PUT requires a genuine fresh password session for the original subject")
	}
	assertPreference(request(http.MethodPut, `{"locale":"en","expectedVersion":"1","noticeVersion":"7"}`, later, http.StatusOK), "en", "2")
	assertPreference(request(http.MethodGet, "", later, http.StatusOK), "en", "2")
	readOriginal()
	var tooSmall bytes.Buffer
	fragment, err := staged.Store.ReadJournal(ctx, staged.Lease, staged.Registry, "identity/i18n", uint64(len(expected)-1), &tooSmall)
	if err == nil || fragment != (identity.PrivacyExportFragmentV1{}) || tooSmall.Len() != 0 {
		t.Fatal("locale journal exceeded the original private staging byte limit")
	}
	proveRegistrationSessionLogout(t, ctx, client, base, origin, later.cookies, later.csrf, later.sessionID, f, features)
}
