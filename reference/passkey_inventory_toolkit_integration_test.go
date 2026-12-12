//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
)

type referencePasskeyConsumerInput struct {
	Endpoint, CeremonyOrigin, Certificate string
	Assertion                             json.RawMessage
	Flow, Device                          string
}

func externalPasskeyConsumerInput(t *testing.T, server *httptest.Server, origin string, assertion map[string]any, flowCookies []*http.Cookie, device *http.Cookie) referencePasskeyConsumerInput {
	t.Helper()
	if server.Certificate() == nil || !referenceAdminInventoryLoopbackOrigin(server.URL) || origin != "https://identity.example" || device == nil || len(flowCookies) != 1 {
		t.Fatal("external passkey inventory requires the original disposable ceremony")
	}
	canonicalCookie := func(cookie *http.Cookie) string {
		t.Helper()
		if cookie == nil || !cookie.Secure || len(cookie.Raw) == 0 || len(cookie.Raw) > 9216 {
			t.Fatal("original passkey ceremony cookie was not retained")
		}
		parsed, err := http.ParseSetCookie(cookie.Raw)
		if err != nil || parsed.Name != cookie.Name || parsed.Value != cookie.Value {
			t.Fatal("passkey ceremony cookie lost its original custody")
		}
		return cookie.Raw
	}
	flowWire, deviceWire := canonicalCookie(flowCookies[0]), canonicalCookie(device)
	wire, err := json.Marshal(assertion)
	if err != nil || len(wire) > 16384 {
		clear(wire)
		t.Fatal("invalid original passkey assertion envelope")
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	return referencePasskeyConsumerInput{server.URL, origin, string(certificate), wire, flowWire, deviceWire}
}

func assertExternalPasskeyInventory(t *testing.T, ctx context.Context, binary string, server *httptest.Server, origin string, assertion map[string]any, flowCookies []*http.Cookie, device *http.Cookie) {
	t.Helper()
	input := externalPasskeyConsumerInput(t, server, origin, assertion, flowCookies, device)
	defer clear(input.Assertion)
	runExternalAdminConsumer(t, ctx, binary, input, "TestReferencePasskeyListLoopback", "IDENTITYTEST_REFERENCE_PASSKEY_LIST_STDIN",
		"identitytest self passkey inventory verified", "reference_passkey_list_test.go:")
}
