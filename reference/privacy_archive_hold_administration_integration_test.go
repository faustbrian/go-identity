//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresAuthenticatedKeyedPrivacyArchiveHoldPlaceRelease(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("local archive holds require the supported filesystem fence")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, privacyArchiveHolds: true,
	}, true)
}

func TestReferencePostgresAuthenticatedKeyedPrivacyArchiveHoldHTTPS(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("local archive holds require the supported filesystem fence")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, privacyArchiveHolds: true, privacyArchiveHoldHTTP: true,
	}, true)
}

func configureReferencePrivacyArchiveHoldHTTP(c *reference.StoreConfiguration, origin string) {
	c.HTTPPrivacyArchiveHold = &reference.HTTPPrivacyArchiveHoldConfiguration{
		Place: true, Release: true, TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)},
		AdminNamespace: "reference-privacy-archive-hold-admin", AdminKey: [32]byte{0x41},
		Denied: func(ctx context.Context, _ organizationhttp.AdminRateEvent) error { return ctx.Err() },
	}
}

type archiveHoldHTTPReceipt struct {
	CommandID   identity.CommandID `json:"commandID"`
	HoldVersion uint64             `json:"holdVersion"`
	AuditID     string             `json:"auditID"`
}

func requestReferencePrivacyArchiveHold(t *testing.T, ctx context.Context, transport *http.Client, targetURL, origin, csrf, key string, cookies []*http.Cookie, request reference.AdminPrivacyArchiveHoldRequest) (int, archiveHoldHTTPReceipt) {
	t.Helper()
	input := struct {
		UserID          identity.UserID `json:"userID"`
		ExpectedVersion uint64          `json:"expectedVersion"`
		Reason          string          `json:"reason"`
	}{request.UserID, request.ExpectedVersion, request.Reason}
	wire, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	call, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	call.Header.Set("Content-Type", "application/json")
	call.Host = strings.TrimPrefix(origin, "https://")
	call.Header.Set("Origin", origin)
	call.Header.Set("X-CSRF-Token", csrf)
	call.Header.Set("Idempotency-Key", key)
	for _, cookie := range cookies {
		call.AddCookie(cookie)
	}
	response, err := transport.Do(call)
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
	closeErr := response.Body.Close()
	var receipt archiveHoldHTTPReceipt
	if readErr != nil || closeErr != nil || len(body) > 4096 || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("hold HTTPS response exceeded the metadata-only contract")
	}
	if response.StatusCode == http.StatusOK {
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&receipt) != nil || receipt.CommandID == "" || receipt.HoldVersion != request.ExpectedVersion+1 || receipt.AuditID == "" || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("missing exact credential-free HTTPS hold receipt")
		}
	}
	if response.StatusCode == http.StatusTooManyRequests {
		seconds, err := strconv.Atoi(response.Header.Get("Retry-After"))
		var denial map[string]json.RawMessage
		if err != nil || seconds < 1 || seconds > 60 || json.Unmarshal(body, &denial) != nil || len(denial) != 1 || string(denial["error"]) != `"rate_limited"` {
			t.Fatal("hold quota denial did not return only its safe error and bounded retry delay")
		}
	}
	return response.StatusCode, receipt
}

type referencePrivacyArchiveHoldAdministrationPolicy struct {
	actor, target identity.UserID
}

func (p *referencePrivacyArchiveHoldAdministrationPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	r := c.Request
	if r.Action != "identity.privacy-export.hold-place" && r.Action != "identity.privacy-export.hold-release" {
		return (referenceRegistrationPolicy{}).Decide(ctx, c)
	}
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	if c.PolicyRevision != 9 || r.Tenant != otpTenant || r.Subject.Kind != authorization.SubjectUser || p.actor == "" || p.target == "" || r.Subject.ID != authorization.SubjectID(p.actor) {
		return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
	}
	selectedTarget := r.Resource.Type == "privacy_archive_hold" && r.Resource.ID == authorization.ResourceID(p.target)
	requestAdmission := r.Resource.Type == "identity.request-admission" && r.Resource.ID == authorization.ResourceID(r.Action)
	if selectedTarget || requestAdmission {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
}

func configureReferencePrivacyArchiveHoldAdministration(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0o700); err != nil {
		t.Fatal("restrict private archive hold directory", err)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal("open private archive hold directory", err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error("close private archive hold directory", err)
		}
	})
	evidence, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{0xe7})
	if err != nil {
		t.Fatal("configure retained archive evidence", err)
	}
	c.PrivacyArchiveHoldAdministration = &reference.PrivacyArchiveHoldAdministrationConfiguration{
		ArchiveRoot: root, EvidenceKeys: []identity.PrivacyExportEvidenceKey{evidence}, Reasons: []string{"security", "reviewed"},
	}
}

func proveReferencePrivacyArchiveHoldAdministration(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, config reference.StoreConfiguration, serverConfig reference.ReferenceConfig, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, policy *referencePrivacyArchiveHoldAdministrationPolicy, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	owner, err := features.PrivacyArchiveHoldAdministration()
	if err != nil || owner == nil || config.PrivacyArchiveHoldAdministration == nil {
		t.Fatal("selected direct archive hold owner unavailable", err)
	}
	if erasure, err := features.PrivacyArchiveErasure(); err == nil || erasure != nil {
		t.Fatal("selecting holds without erasure enabled an erasure worker", err)
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	actorCookies, actorCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "archive-hold-administrator")
	actor := organizationHumanFromSession(t, ctx, sessions, actorCookies, actorCSRF)
	otherCookies, otherCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "archive-hold-unauthorized")
	other := organizationHumanFromSession(t, ctx, sessions, otherCookies, otherCSRF)
	target := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "archive-hold-target")
	if actor.user == other.user || actor.user == target.user || other.user == target.user {
		t.Fatal("archive hold requires distinct genuinely authenticated identities")
	}
	policy.actor, policy.target = actor.user, target.user
	actorSynchronizer, err := session.ParseCSRFToken(actorCSRF)
	if err != nil {
		t.Fatal(err)
	}
	otherSynchronizer, err := session.ParseCSRFToken(other.csrf)
	if err != nil {
		t.Fatal(err)
	}
	key := func(value string) identity.IdempotencyKey {
		t.Helper()
		key, err := identity.NewIdempotencyKey([]byte(value))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	type subjectState struct {
		held                              bool
		version, epoch                    uint64
		identityVersion, authorityVersion uint64
	}
	readTarget := func() subjectState {
		t.Helper()
		var found subjectState
		if err := f.pool.Raw().QueryRow(ctx, `SELECT legal_hold,legal_hold_version,privacy_epoch,version,authority_version
FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(target.user)).Scan(&found.held, &found.version, &found.epoch, &found.identityVersion, &found.authorityVersion); err != nil {
			t.Fatal("read authoritative archive hold subject", err)
		}
		return found
	}
	effects := func() [4]int {
		t.Helper()
		var found [4]int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.request_key_mappings),
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose IN ('identity.privacy-export.hold-place','identity.privacy-export.hold-release')),
 (SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND action IN ('identity.privacy_export.place_hold','identity.privacy_export.release_hold') AND outcome=$2),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN identity.commands c USING(command_id) WHERE c.tenant_id=$1 AND c.purpose IN ('identity.privacy-export.hold-place','identity.privacy-export.hold-release'))`, otpTenant, int64(audit.OutcomeSucceeded)).Scan(&found[0], &found[1], &found[2], &found[3]); err != nil {
			t.Fatal("read archive hold command, audit and lifecycle effects", err)
		}
		return found
	}
	holdName := sha256.Sum256([]byte("identity-archive-erasure-hold-v1\x00" + otpTenant + "\x00" + string(target.user)))
	stateName := "hold-v1-" + hex.EncodeToString(holdName[:]) + ".state"
	root := config.PrivacyArchiveHoldAdministration.ArchiveRoot
	assertFence := func(version uint64, held bool) {
		t.Helper()
		file, err := root.Open(stateName)
		if err != nil {
			t.Fatal("durable private subject hold fence unavailable", err)
		}
		info, statErr := file.Stat()
		data, readErr := io.ReadAll(io.LimitReader(file, 10))
		closeErr := file.Close()
		var heldByte byte
		if held {
			heldByte = 1
		}
		if statErr != nil || readErr != nil || closeErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || len(data) != 9 || binary.BigEndian.Uint64(data[:8]) != version || data[8] != heldByte {
			t.Fatal("archive hold fence lost exact version, hold state or private file custody")
		}
	}
	assertReceipt := func(result identity.CommandResult, registration kernel.FeatureRegistration, before uint64) {
		t.Helper()
		b := result.Binding
		if result.Validate() != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.Operation != registration.Operation || result.Feature.BeforeVersion != before || result.Feature.AfterVersion != before+1 || b.CommandID == "" || b.TenantID != otpTenant || b.UserID != target.user || b.ActorID != identity.ActorID(actor.user) || b.ActorKind != authorization.SubjectUser || b.RecordID != string(target.user) || b.OperationID != registration.Operation.OperationID || result.AuditEventID == "" {
			t.Fatal("hold receipt lost authenticated actor, exact target or sequential native transition")
		}
	}
	assertProtectedEffects := func(result identity.CommandResult, auditAction, event string) {
		t.Helper()
		command, err := base64.RawURLEncoding.DecodeString(string(result.Binding.CommandID))
		if err != nil {
			t.Fatal("archive hold command identity invalid", err)
		}
		var audits int
		var payload []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id
  WHERE b.command_id=$1 AND r.action=$2 AND r.actor_id=$3 AND r.subject_type='privacy_archive_hold'
  AND r.subject_id=$4 AND r.outcome=$5 AND r.record_id=$7 AND b.tenant_id=$8 AND r.tenant_id=$8
  AND b.retention_policy_version>0 AND convert_from(r.canonical_record,'UTF8')::jsonb #>> '{attributes,retention.class}'='protected'),
 (SELECT m.payload FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id
  WHERE b.command_id=$1 AND b.tenant_id=$8 AND b.event_index=0 AND m.topic=$6)`, command, auditAction, string(actor.user), string(target.user), int64(audit.OutcomeSucceeded), event, result.AuditEventID, otpTenant).Scan(&audits, &payload); err != nil || audits != 1 {
			t.Fatal("exact archive hold lacks its protected actor/subject audit or lifecycle event", err)
		}
		var lifecycle struct {
			CommandID     string `json:"command_id"`
			TenantID      string `json:"tenant_id"`
			UserID        string `json:"user_id"`
			OperationID   string `json:"operation_id"`
			SubjectType   string `json:"subject_type"`
			SubjectID     string `json:"subject_id"`
			BeforeVersion string `json:"before_version"`
			AfterVersion  string `json:"after_version"`
		}
		if json.Unmarshal(payload, &lifecycle) != nil || lifecycle.CommandID != string(result.Binding.CommandID) || lifecycle.TenantID != otpTenant || lifecycle.UserID != string(target.user) || lifecycle.OperationID != result.Binding.OperationID || lifecycle.SubjectType != "privacy_archive_hold" || lifecycle.SubjectID != string(target.user) || lifecycle.BeforeVersion != strconv.FormatUint(result.Feature.BeforeVersion, 10) || lifecycle.AfterVersion != strconv.FormatUint(result.Feature.AfterVersion, 10) {
			t.Fatal("hold lifecycle lost exact native command, target or version transition")
		}
	}
	initial := readTarget()
	if initial.held || initial.version == 0 || initial.epoch == 0 {
		t.Fatal("genuine target did not begin with an unheld primary fence")
	}
	const placeKey = "reference-archive-hold-place"
	const placePath = "/v1/privacy-export/hold-place"
	const releasePath = "/v1/privacy-export/hold-release"
	place := reference.AdminPrivacyArchiveHoldRequest{
		TenantID: otpTenant, UserID: target.user, Bearer: auth.NewBearerCredential(actorCookies[0].Value),
		CSRF: actorSynchronizer, Key: key(placeKey), ExpectedVersion: initial.version, Reason: "security",
	}
	baseline := effects()
	wrongCSRF := place
	wrongCSRF.Key, wrongCSRF.CSRF = key("reference-archive-hold-csrf"), otherSynchronizer
	unauthorized := place
	unauthorized.Key, unauthorized.Bearer, unauthorized.CSRF = key("reference-archive-hold-unauthorized"), auth.NewBearerCredential(other.cookies[0].Value), otherSynchronizer
	wrongTarget := place
	wrongTarget.Key, wrongTarget.UserID = key("reference-archive-hold-wrong-target"), other.user
	for _, denial := range []struct {
		name    string
		request reference.AdminPrivacyArchiveHoldRequest
	}{
		{"wrong CSRF", wrongCSRF},
		{"fresh but unauthorized TOTP actor", unauthorized},
		{"authorized actor with an unauthorized target", wrongTarget},
	} {
		result, err := owner.Place(ctx, denial.request)
		if err == nil || result.Outcome == identity.CommitOutcomeCommitted || readTarget() != initial || effects() != baseline {
			t.Fatal(denial.name, "admitted a hold or changed successful protected effects", err)
		}
	}
	if _, err := root.Stat(stateName); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("authentication or authorization denial installed a subject hold fence", err)
	}
	selectedHTTP := config.HTTPPrivacyArchiveHold != nil
	var httpPlaced archiveHoldHTTPReceipt
	if selectedHTTP {
		status, _ := requestReferencePrivacyArchiveHold(t, ctx, &transport, base+placePath, origin, otherCSRF, "reference-hold-http-denied", otherCookies, place)
		if status != http.StatusForbidden || readTarget() != initial || effects() != baseline {
			t.Fatal("HTTPS ordinary policy denial changed archive hold state", status)
		}
		status, httpPlaced = requestReferencePrivacyArchiveHold(t, ctx, &transport, base+placePath, origin, actorCSRF, placeKey, actorCookies, place)
		if status != http.StatusOK {
			t.Fatal("authorized HTTPS hold placement failed", status)
		}
	} else {
		for _, path := range []string{placePath, releasePath} {
			if status, _ := requestReferencePrivacyArchiveHold(t, ctx, &transport, base+path, origin, actorCSRF, placeKey, actorCookies, place); status != http.StatusNotFound {
				t.Fatal("the native-only profile mounted an archive hold route", status)
			}
		}
	}
	placed, err := owner.Place(ctx, place)
	if err != nil {
		t.Fatal("authenticated hold placement failed", err)
	}
	assertReceipt(placed, kernel.PrivacyArchiveHoldPlaceRegistration(), initial.version)
	if selectedHTTP && httpPlaced != (archiveHoldHTTPReceipt{placed.Binding.CommandID, placed.Feature.AfterVersion, placed.AuditEventID}) {
		t.Fatal("HTTPS placement did not report the original native receipt")
	}
	held := initial
	held.held, held.version, held.epoch = true, initial.version+1, initial.epoch+1
	if readTarget() != held || effects() != [4]int{baseline[0] + 1, baseline[1] + 1, baseline[2] + 1, baseline[3] + 1} {
		t.Fatal("hold placement did not atomically advance only the hold version and privacy epoch once")
	}
	assertFence(held.version, true)
	assertProtectedEffects(placed, "identity.privacy_export.place_hold", "privacy.archive_hold_placed.v1")
	afterPlace := effects()
	if retried, err := owner.Place(ctx, place); err != nil || !reflect.DeepEqual(retried, placed) || readTarget() != held || effects() != afterPlace {
		t.Fatal("exact placement retry did not retain the original receipt without duplicate effects", err)
	}
	assertFence(held.version, true)
	changed := place
	changed.Reason = "reviewed"
	var conflict identity.ConflictError
	if result, err := owner.Place(ctx, changed); !errors.As(err, &conflict) || result.Outcome == identity.CommitOutcomeCommitted || readTarget() != held || effects() != afterPlace {
		t.Fatal("changed placement intent reused the committed request key", err)
	}
	reopen := func(current reference.StoreSet) (reference.StoreSet, *reference.PrivacyArchiveHoldAdministrationService) {
		t.Helper()
		if err := current.Close(ctx); err != nil {
			t.Fatal("close archive hold graph before reopening", err)
		}
		reopenedRoot, err := os.OpenRoot(config.PrivacyArchiveHoldAdministration.ArchiveRoot.Name())
		if err != nil {
			t.Fatal("reopen original private archive directory", err)
		}
		t.Cleanup(func() {
			if err := reopenedRoot.Close(); err != nil {
				t.Error(err)
			}
		})
		nextConfig := config
		nextHold := *config.PrivacyArchiveHoldAdministration
		nextHold.ArchiveRoot = reopenedRoot
		nextConfig.PrivacyArchiveHoldAdministration = &nextHold
		stores, err := reference.ComposeStores(nextConfig, deps)
		if err != nil {
			t.Fatal("recompose archive hold stores", err)
		}
		t.Cleanup(func() {
			bounded, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := stores.Close(bounded); err != nil {
				t.Error(err)
			}
		})
		providers, err := reference.ComposeProviders(stores)
		if err != nil {
			t.Fatal(err)
		}
		reopenedWorkers, err := reference.ComposeWorkers(stores, providers, workerConfigs...)
		if err != nil {
			t.Fatal(err)
		}
		reopenedFeatures, err := reference.ComposeFeatures(stores, providers, reopenedWorkers)
		if err != nil {
			t.Fatal(err)
		}
		if err := reopenedFeatures.Initialize(ctx); err != nil {
			t.Fatal("initialize reopened archive hold graph", err)
		}
		if selectedHTTP {
			reopenedServer, err := reference.NewServer(serverConfig, deps, reopenedFeatures)
			if err != nil {
				t.Fatal("compose reopened HTTPS archive hold graph", err)
			}
			listener := httptest.NewTLSServer(reopenedServer.Handler())
			t.Cleanup(listener.Close)
			transport, base = *listener.Client(), listener.URL
		}
		reopened, err := reopenedFeatures.PrivacyArchiveHoldAdministration()
		if err != nil || reopened == nil {
			t.Fatal("reopened direct archive hold owner unavailable", err)
		}
		root = reopenedRoot
		return stores, reopened
	}
	reopenedStores, owner := reopen(f.stores)
	if readTarget() != held || effects() != afterPlace {
		t.Fatal("reopen lost committed held primary or protected effects")
	}
	assertFence(held.version, true)
	assertProtectedEffects(placed, "identity.privacy_export.place_hold", "privacy.archive_hold_placed.v1")
	if retried, err := owner.Place(ctx, place); err != nil || !reflect.DeepEqual(retried, placed) || effects() != afterPlace {
		t.Fatal("reopened owner did not recover exact held receipt", err)
	}
	if selectedHTTP {
		status, receipt := requestReferencePrivacyArchiveHold(t, ctx, &transport, base+placePath, origin, actorCSRF, placeKey, actorCookies, place)
		if status != http.StatusOK || receipt != httpPlaced || effects() != afterPlace {
			t.Fatal("reopened HTTPS placement did not recover the original receipt", status)
		}
	}
	const releaseKey = "reference-archive-hold-release"
	release := place
	release.Key, release.ExpectedVersion, release.Reason = key(releaseKey), held.version, "reviewed"
	wrongCSRF = release
	wrongCSRF.Key, wrongCSRF.CSRF = key("reference-archive-hold-release-csrf"), otherSynchronizer
	unauthorized = release
	unauthorized.Key, unauthorized.Bearer, unauthorized.CSRF = key("reference-archive-hold-release-unauthorized"), auth.NewBearerCredential(other.cookies[0].Value), otherSynchronizer
	for _, denied := range []reference.AdminPrivacyArchiveHoldRequest{wrongCSRF, unauthorized} {
		result, err := owner.Release(ctx, denied)
		if err == nil || result.Outcome == identity.CommitOutcomeCommitted || readTarget() != held || effects() != afterPlace {
			t.Fatal("unauthenticated or unauthorized release changed successful protected effects", err)
		}
		assertFence(held.version, true)
	}
	stale := release
	stale.Key, stale.ExpectedVersion = key("reference-archive-hold-stale-release"), initial.version
	if result, err := owner.Release(ctx, stale); !errors.As(err, &conflict) || result.Outcome == identity.CommitOutcomeCommitted || readTarget() != held {
		t.Fatal("stale release cleared the original hold", err)
	}
	assertFence(held.version, true)
	beforeRelease := effects()
	var httpReleased archiveHoldHTTPReceipt
	if selectedHTTP {
		var status int
		status, httpReleased = requestReferencePrivacyArchiveHold(t, ctx, &transport, base+releasePath, origin, actorCSRF, releaseKey, actorCookies, release)
		if status != http.StatusOK {
			t.Fatal("authorized HTTPS hold release failed", status)
		}
	}
	released, err := owner.Release(ctx, release)
	if err != nil {
		t.Fatal("authenticated hold release failed", err)
	}
	assertReceipt(released, kernel.PrivacyArchiveHoldReleaseRegistration(), held.version)
	if selectedHTTP && httpReleased != (archiveHoldHTTPReceipt{released.Binding.CommandID, released.Feature.AfterVersion, released.AuditEventID}) {
		t.Fatal("HTTPS release did not report the original native receipt")
	}
	final := held
	final.held, final.version = false, held.version+1
	if readTarget() != final || final.epoch != initial.epoch+1 || effects() != [4]int{beforeRelease[0] + 1, beforeRelease[1] + 1, beforeRelease[2] + 1, beforeRelease[3] + 1} {
		t.Fatal("release restored an old privacy epoch or changed unrelated identity authority")
	}
	assertFence(final.version, false)
	assertProtectedEffects(released, "identity.privacy_export.release_hold", "privacy.archive_hold_released.v1")
	afterRelease := effects()
	_, owner = reopen(reopenedStores)
	if readTarget() != final || effects() != afterRelease {
		t.Fatal("reopen lost released primary or protected effects")
	}
	assertFence(final.version, false)
	assertProtectedEffects(placed, "identity.privacy_export.place_hold", "privacy.archive_hold_placed.v1")
	assertProtectedEffects(released, "identity.privacy_export.release_hold", "privacy.archive_hold_released.v1")
	if retried, err := owner.Release(ctx, release); err != nil || !reflect.DeepEqual(retried, released) || readTarget() != final || effects() != afterRelease {
		t.Fatal("reopened release retry repeated transition, audit or lifecycle", err)
	}
	if selectedHTTP {
		status, receipt := requestReferencePrivacyArchiveHold(t, ctx, &transport, base+releasePath, origin, actorCSRF, releaseKey, actorCookies, release)
		if status != http.StatusOK || receipt != httpReleased || effects() != afterRelease {
			t.Fatal("reopened HTTPS release did not recover the original receipt", status)
		}
		// The shared administrator policy allows 30 requests per actor per
		// minute. Exact retries are admitted individually, even after restart.
		for i := 0; i <= 30; i++ {
			status, receipt = requestReferencePrivacyArchiveHold(t, ctx, &transport, base+releasePath, origin, actorCSRF, releaseKey, actorCookies, release)
			if status == http.StatusTooManyRequests {
				break
			}
			if status != http.StatusOK || receipt != httpReleased {
				t.Fatal("rate-limited retries lost the original release receipt", status)
			}
		}
		if status != http.StatusTooManyRequests {
			t.Fatal("release retries did not debit the actual shared administrator budget")
		}
		place.ExpectedVersion = final.version
		if status, _ := requestReferencePrivacyArchiveHold(t, ctx, &transport, base+placePath, origin, actorCSRF, "reference-hold-after-quota", actorCookies, place); status != http.StatusTooManyRequests || readTarget() != final || effects() != afterRelease {
			t.Fatal("hold placement did not share the quota or wrote a command despite denial", status)
		}
	}
	assertFence(final.version, false)
}
