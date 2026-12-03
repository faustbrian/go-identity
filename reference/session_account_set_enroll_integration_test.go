//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// enrollReferenceAccountSetBrowser spends exactly four enrollment admissions on
// the shared client IP. The caller supplies genuine ordinary sessions and the
// server-issued sealed marker; all returned slot custody comes from HTTPS.
func enrollReferenceAccountSetBrowser(t *testing.T, ctx context.Context, client *http.Client, base, origin string, marker *http.Cookie, first, second organizationTestHuman) (*http.Cookie, *http.Cookie, string) {
	t.Helper()
	if client == nil || !strings.HasPrefix(base, "https://") || !strings.HasPrefix(origin, "https://") || marker == nil || marker.Name != "__Host-identity-account-set" || marker.Value == "" {
		t.Fatal("browser enrollment requires genuine HTTPS bootstrap custody")
	}
	if len(first.cookies) != 1 || len(second.cookies) != 1 || first.cookies[0] == nil || second.cookies[0] == nil || first.cookies[0].Value == "" || second.cookies[0].Value == "" || first.user == second.user || first.sessionID == "" || second.sessionID == "" || first.sessionID == second.sessionID || first.csrf == "" || second.csrf == "" || first.csrf == second.csrf {
		t.Fatal("browser enrollment requires two distinct genuine ordinary sessions")
	}
	transport := *client
	transport.Jar = nil
	transport.Timeout = 5 * time.Second
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	type enrollmentResponse struct {
		CommitOutcome string `json:"commitOutcome"`
		CommandID     string `json:"commandID"`
		ContainerID   string `json:"containerID"`
		SessionID     string `json:"sessionID"`
		SetVersion    uint64 `json:"setVersion"`
		CookieSlot    uint8  `json:"cookieSlot"`
		Error         string `json:"error"`
	}
	call := func(joining organizationTestHuman, version uint64, key string, currentSlot *http.Cookie, currentCSRF string) (*http.Response, enrollmentResponse, int) {
		t.Helper()
		body := fmt.Sprintf(`{"joiningSessionID":%q,"expectedSetVersion":%d}`, joining.sessionID, version)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/session/container/enroll", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Idempotency-Key", key)
		request.Header.Set("X-CSRF-Token", joining.csrf)
		request.AddCookie(marker)
		request.AddCookie(joining.cookies[0])
		if currentSlot != nil {
			request.AddCookie(currentSlot)
			request.Header.Set("X-Account-Set-Caller-Slot", "1")
			request.Header.Set("X-Account-Set-Current-CSRF", currentCSRF)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("browser enrollment transport failed", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 4096 || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("browser enrollment lost bounded credential-free JSON custody", response.StatusCode)
		}
		for _, secret := range []string{marker.Value, first.cookies[0].Value, first.csrf, second.cookies[0].Value, second.csrf} {
			if strings.Contains(string(wire), secret) {
				t.Fatal("browser enrollment disclosed original credential material")
			}
		}
		var result enrollmentResponse
		var fields map[string]json.RawMessage
		if json.Unmarshal(wire, &result) != nil || json.Unmarshal(wire, &fields) != nil || fields == nil {
			t.Fatal("browser enrollment returned invalid JSON", response.StatusCode)
		}
		return response, result, len(fields)
	}
	assertFresh := func(response *http.Response, result enrollmentResponse, fields int, joining organizationTestHuman, version uint64, slot uint8) *http.Cookie {
		t.Helper()
		_, commandErr := identity.ParseCommandID(result.CommandID)
		_, containerErr := identity.ParseSubjectID(result.ContainerID)
		if response.StatusCode != http.StatusOK || fields != 6 || result.CommitOutcome != "committed" || commandErr != nil || containerErr != nil || result.SessionID != joining.sessionID || result.SetVersion != version || result.CookieSlot != slot || result.Error != "" {
			t.Fatal("fresh browser enrollment lost its exact committed original and assigned slot", response.StatusCode)
		}
		cookies := response.Cookies()
		if len(response.Header.Values("Set-Cookie")) != 1 || len(cookies) != 1 {
			t.Fatal("fresh browser enrollment did not deliver only its assigned slot")
		}
		cookie := cookies[0]
		ordinary := joining.cookies[0]
		if cookie.Name != fmt.Sprintf("__Host-identity-account-slot-%d", slot) || cookie.Value != ordinary.Value || !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" || cookie.SameSite != http.SameSiteStrictMode || cookie.Partitioned || cookie.Quoted || len(cookie.Unparsed) != 0 {
			t.Fatal("enrollment changed the original bearer or weakened strict host-only slot custody")
		}
		if !cookie.Expires.Equal(ordinary.Expires) || ordinary.MaxAge == 0 && cookie.MaxAge != 0 || ordinary.MaxAge > 0 && (cookie.MaxAge <= 0 || cookie.MaxAge > ordinary.MaxAge) {
			t.Fatal("enrollment renewed the original cookie deadline or changed its persistence")
		}
		return cookie
	}

	firstResponse, firstResult, fields := call(first, 0, "m38-reference-browser-enroll-first", nil, "")
	firstSlot := assertFresh(firstResponse, firstResult, fields, first, 1, 1)

	deniedResponse, denied, fields := call(second, 1, "m38-reference-browser-enroll-wrong-current", firstSlot, second.csrf)
	if deniedResponse.StatusCode != http.StatusForbidden || fields != 2 || denied.CommitOutcome != "none" || denied.Error != "enrollment_denied" || denied.CommandID != "" || denied.ContainerID != "" || denied.SessionID != "" || denied.SetVersion != 0 || denied.CookieSlot != 0 || len(deniedResponse.Header.Values("Set-Cookie")) != 0 {
		t.Fatal("browser enrollment accepted a genuine foreign current synchronizer or disclosed custody", deniedResponse.StatusCode)
	}

	const secondKey = "m38-reference-browser-enroll-second"
	secondResponse, secondResult, fields := call(second, 1, secondKey, firstSlot, first.csrf)
	secondSlot := assertFresh(secondResponse, secondResult, fields, second, 2, 2)
	if secondResult.ContainerID != firstResult.ContainerID || secondResult.CommandID == firstResult.CommandID {
		t.Fatal("second enrollment changed the browser container or reused the first command")
	}

	replayResponse, replay, fields := call(second, 1, secondKey, firstSlot, first.csrf)
	if replayResponse.StatusCode != http.StatusOK || fields != 2 || replay.CommitOutcome != "committed" || replay.CommandID != secondResult.CommandID || replay.ContainerID != "" || replay.SessionID != "" || replay.SetVersion != 0 || replay.CookieSlot != 0 || replay.Error != "" || len(replayResponse.Header.Values("Set-Cookie")) != 0 {
		t.Fatal("same-key browser enrollment replay changed the receipt or redelivered custody", replayResponse.StatusCode)
	}
	return firstSlot, secondSlot, firstResult.ContainerID
}
