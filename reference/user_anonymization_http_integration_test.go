//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

const referenceAnonymizationKey = "reference-user-anonymization"

func configureReferenceUserAnonymizationHTTP(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	// An existing administrative feature keeps its quota configuration. The
	// optional newcomer must borrow it rather than claim a second owner.
	configureReferenceAdminSessionListHTTP(t, c)
	c.HTTPUserAnonymization = &reference.HTTPUserAnonymizationConfiguration{
		TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)},
	}
	c.HTTPAdminSessionList.Denied = func(ctx context.Context, event organizationhttp.AdminRateEvent) error {
		if event.Operation != identity.UserAnonymizeOperation && event.Operation != "identity.admin.session-list" || event.Reason != "limited" && event.Reason != "unavailable" {
			t.Error("shared administrative quota lost its exact operation or redacted denial reason")
		}
		return ctx.Err()
	}
}

type referenceAnonymizeHTTPReceipt struct {
	CommandID              identity.CommandID `json:"commandID"`
	CommitOutcome          string             `json:"commitOutcome"`
	Status                 string             `json:"status"`
	CascadeID              identity.CascadeID `json:"cascadeID"`
	Generation             string             `json:"generation"`
	UserVersion            string             `json:"userVersion"`
	LegalHold              bool               `json:"legalHold"`
	LegalHoldVersion       string             `json:"legalHoldVersion"`
	RetentionPolicyVersion string             `json:"retentionPolicyVersion"`
}

func referenceAnonymizationRequest(t *testing.T, ctx context.Context, config reference.StoreConfiguration, owner *reference.UserAnonymizationService, input reference.AdminUserAnonymizeKeyRequest, admin reference.AdminUserAnonymizeSession, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, toolkit *referenceUserAnonymizationToolkit) (identity.CommandResult, error) {
	t.Helper()
	if config.HTTPUserAnonymization == nil {
		return owner.RequestKeyed(ctx, input, admin)
	}
	if config.HTTPPreAuth == nil || config.HTTPPreAuth.Device == nil {
		t.Fatal("anonymization HTTPS requires the existing browser-device policy")
	}
	devices, err := session.NewBrowserDeviceCodec(*config.HTTPPreAuth.Device)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := devices.Issue(ctx, time.Now(), input.TenantID, origin)
	if err != nil {
		t.Fatal(err)
	}
	device, err := http.ParseSetCookie(issued.CookieHeader())
	if err != nil {
		t.Fatal("browser device did not yield its legitimate cookie", err)
	}
	post := func(phase string, body map[string]string) []byte {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(wire)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/user/anonymize", bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		req.Header.Set("X-CSRF-Token", csrf)
		req.Header.Set("Idempotency-Key", referenceAnonymizationKey)
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		if phase == "initial" {
			req.AddCookie(device)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal("anonymization HTTPS transport", err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 16385))
		if err != nil || len(data) > 16384 || resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" || len(resp.Header.Values("Set-Cookie")) != 0 {
			var failure struct {
				CommitOutcome string `json:"commitOutcome"`
				Error         string `json:"error"`
			}
			_ = json.Unmarshal(data, &failure)
			t.Fatal("anonymization HTTPS did not return a bounded pending receipt", phase, resp.StatusCode, failure.CommitOutcome, failure.Error, err)
		}
		return data
	}
	const password = "synthetic-registration-password"
	var first []byte
	if toolkit == nil {
		first = post("initial", map[string]string{"userID": string(input.TargetID), "reason": string(input.Reason), "password": password})
		retry := post("retry", map[string]string{"userID": string(input.TargetID), "reason": string(input.Reason)})
		if !bytes.Equal(first, retry) {
			t.Fatal("HTTPS retry changed the original pending receipt")
		}
	} else {
		if len(cookies) != 1 || device.Name != "__Host-identity_device" || base != origin {
			t.Fatal("external anonymization requires the exact original loopback origin, admin session and device")
		}
		first = toolkit.accept(t, ctx, referenceUserAnonymizationToolkitInput{
			Origin: origin, CookieName: cookies[0].Name, CookieValue: cookies[0].Value, DeviceValue: device.Value,
			UserID: string(input.TargetID), Reason: string(input.Reason), Password: password, Synchronizer: csrf, RequestKey: referenceAnonymizationKey,
		})
	}
	defer clear(first)
	input.Password = primitive.Secret{}
	result, err := owner.RequestKeyed(ctx, input, admin)
	if err != nil || result.UserAnonymize == nil {
		t.Fatal("HTTPS did not commit into the existing keyed native owner", err)
	}
	receipt := result.UserAnonymize
	want := referenceAnonymizeHTTPReceipt{CommandID: result.Binding.CommandID, CommitOutcome: "committed", Status: "pending", CascadeID: receipt.CascadeID,
		Generation: strconv.FormatUint(receipt.Generation, 10), UserVersion: strconv.FormatUint(receipt.UserVersion, 10), LegalHold: receipt.LegalHold,
		LegalHoldVersion: strconv.FormatUint(receipt.LegalHoldVersion, 10), RetentionPolicyVersion: strconv.FormatUint(receipt.RetentionPolicyVersion, 10)}
	var got referenceAnonymizeHTTPReceipt
	decoder := json.NewDecoder(bytes.NewReader(first))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&got); err != nil || got != want {
		t.Fatal("HTTPS projection did not match the safe native pending receipt", err)
	}
	return result, nil
}
