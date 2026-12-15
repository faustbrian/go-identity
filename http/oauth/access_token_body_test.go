package oauthhttp

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

func accessTokenBodyDecoder(t *testing.T, maximum uint64) *identityhttp.RequestDecoder {
	t.Helper()
	decoder, err := identityhttp.NewRequestDecoder(identityhttp.Limits{
		MaximumHeaderBytes: 1024, MaximumURLBytes: 1024,
		MaximumBodyBytes: maximum, MaximumDecodedBytes: maximum,
		MaximumFields: 80, MaximumDepth: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	return decoder
}

func TestAccessTokenBodyEnforcesPortableScopeBounds(t *testing.T) {
	maximumScopes := make([]string, 64)
	for index := range maximumScopes {
		maximumScopes[index] = "scope" + strconv.Itoa(index)
	}
	maximumScopes[0] = strings.Repeat("s", 128)
	for _, test := range []struct {
		name   string
		scopes []string
		valid  bool
	}{
		{"maximum exact selection", maximumScopes, true},
		{"too many scopes", append(slices.Clone(maximumScopes), "extra"), false},
		{"scope too long", []string{strings.Repeat("s", 129)}, false},
		{"empty scope", []string{""}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			body, err := json.Marshal(map[string]any{"accountID": "account-a", "scopes": test.scopes, "refresh": "stored_only"})
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("POST", "/v1/account/access-token", strings.NewReader(string(body)))
			r.Header.Set("Content-Type", "application/json")
			got, err := decodeAccessTokenBody(accessTokenBodyDecoder(t, 16384), r, accessTokenBodyKey(t))
			if test.valid {
				if err != nil || !slices.Equal(got.Scopes.Values(), test.scopes) {
					t.Fatal("maximum portable scope selection was changed or rejected")
				}
			} else if !errors.Is(err, identityhttp.ErrInvalidInput) || got.Scopes.Valid() {
				t.Fatal("out-of-bound scopes accepted or partially mapped")
			}
		})
	}
}

func accessTokenBodyKey(t *testing.T) identity.IdempotencyKey {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte("synthetic-access-retry"))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestAccessTokenBodyPreservesExactAccountScopesAndHeaderKey(t *testing.T) {
	for _, scopes := range [][]string{{"profile", "email"}, {}} {
		body, err := json.Marshal(map[string]any{"accountID": "account-a", "scopes": scopes, "refresh": "stored_only"})
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", "/v1/account/access-token", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		key := accessTokenBodyKey(t)
		got, err := decodeAccessTokenBody(accessTokenBodyDecoder(t, 16384), r, key)
		if err != nil || got.Validate() != nil || got.Account != "account-a" || got.IdempotencyKey != key {
			t.Fatal("valid exact request was not mapped to the portable contract")
		}
		if got.Scopes.Values() == nil || !slices.Equal(got.Scopes.Values(), scopes) {
			t.Fatal("explicit scopes were omitted, reordered or broadened")
		}
	}
}

func TestAccessTokenBodyRejectsIncompleteOrUnsupportedInputAtomically(t *testing.T) {
	for _, test := range []struct{ name, body string }{
		{"missing account", `{"scopes":[],"refresh":"stored_only"}`},
		{"missing scopes", `{"accountID":"account-a","refresh":"stored_only"}`},
		{"null scopes", `{"accountID":"account-a","scopes":null,"refresh":"stored_only"}`},
		{"missing policy", `{"accountID":"account-a","scopes":[]}`},
		{"null policy", `{"accountID":"account-a","scopes":[],"refresh":null}`},
		{"unsupported policy", `{"accountID":"account-a","scopes":[],"refresh":"refresh"}`},
		{"empty account", `{"accountID":"","scopes":[],"refresh":"stored_only"}`},
		{"non-string scope", `{"accountID":"account-a","scopes":[1],"refresh":"stored_only"}`},
		{"duplicate scope", `{"accountID":"account-a","scopes":["email","email"],"refresh":"stored_only"}`},
		{"unknown member", `{"accountID":"account-a","scopes":[],"refresh":"stored_only","displayName":"sample"}`},
		{"body key", `{"accountID":"account-a","scopes":[],"refresh":"stored_only","idempotencyKey":"synthetic-access-retry"}`},
		{"wrong account spelling", `{"account":"account-a","scopes":[],"refresh":"stored_only"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/v1/account/access-token", strings.NewReader(test.body))
			r.Header.Set("Content-Type", "application/json")
			got, err := decodeAccessTokenBody(accessTokenBodyDecoder(t, 16384), r, accessTokenBodyKey(t))
			if !errors.Is(err, identityhttp.ErrInvalidInput) || got.Account != "" || got.Scopes.Valid() || got.IdempotencyKey != (identity.IdempotencyKey{}) {
				t.Fatal("invalid body accepted or partial request returned")
			}
		})
	}
}

func TestAccessTokenBodyUsesConfiguredBoundAndRequiresParsedKey(t *testing.T) {
	const body = `{"accountID":"account-a","scopes":[],"refresh":"stored_only"}`
	for _, test := range []struct {
		name    string
		body    string
		maximum uint64
		key     identity.IdempotencyKey
	}{
		{"body over configured bound", strings.Repeat(" ", 1024) + body, 1024, accessTokenBodyKey(t)},
		{"no parsed header key", body, 16384, identity.IdempotencyKey{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/v1/account/access-token", strings.NewReader(test.body))
			r.Header.Set("Content-Type", "application/json")
			got, err := decodeAccessTokenBody(accessTokenBodyDecoder(t, test.maximum), r, test.key)
			if !errors.Is(err, identityhttp.ErrInvalidInput) || got.Account != "" || got.Scopes.Valid() {
				t.Fatal("invalid bounded request accepted or partially mapped")
			}
		})
	}
}
