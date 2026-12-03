package sessionhttp

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

func accountSetSlotDecoder(t *testing.T) *identityhttp.RequestDecoder {
	t.Helper()
	decoder, err := identityhttp.NewRequestDecoder(identityhttp.Limits{
		MaximumHeaderBytes: 16384, MaximumURLBytes: 2048,
		MaximumBodyBytes: 1024, MaximumDecodedBytes: 2048,
		MaximumFields: 32, MaximumDepth: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	return decoder
}

func accountSetSlotWire(slot uint8) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{slot}, 32))
}

func TestReadAccountSetSlotCookiePreservesOnlyExplicitOriginalSlot(t *testing.T) {
	decoder := accountSetSlotDecoder(t)
	key, err := session.NewDigestKey(1, bytes.Repeat([]byte{42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	for slot := uint8(1); slot <= 8; slot++ {
		t.Run(strconv.Itoa(int(slot)), func(t *testing.T) {
			name, err := accountSetSlotCookieName(slot)
			if err != nil || name != "__Host-identity-account-slot-"+strconv.Itoa(int(slot)) {
				t.Fatal("explicit slot did not retain its fixed host cookie name")
			}
			r := httptest.NewRequest(http.MethodPost, "/account-set/select?unrelated=safe", nil)
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: accountSetSlotWire(9)})
			r.AddCookie(&http.Cookie{Name: "__Host-identity-account-set", Value: "unrelated-container-custody"})
			for other := uint8(1); other <= 8; other++ {
				r.AddCookie(&http.Cookie{
					Name: "__Host-identity-account-slot-" + strconv.Itoa(int(other)), Value: accountSetSlotWire(other),
				})
			}
			r.Header.Set("Cookie", `preference="safe"; `+r.Header.Get("Cookie"))

			got, present, err := readAccountSetSlotCookie(decoder, r, slot)
			if err != nil || !present || got.Kind() != session.CredentialCookie {
				t.Fatal("explicit selected cookie did not produce cookie-transport custody")
			}
			token, err := session.ParseToken(accountSetSlotWire(slot))
			if err != nil {
				t.Fatal(err)
			}
			want, err := token.Digest(key, "tenant-a")
			if err != nil {
				t.Fatal(err)
			}
			actual, err := got.Digest(key, "tenant-a")
			if err != nil || actual != want {
				t.Fatal("selected custody changed or used another account's original token")
			}
		})
	}
}

func TestReadAccountSetSlotCookieNeverFallsBackWhenAbsent(t *testing.T) {
	decoder := accountSetSlotDecoder(t)
	for _, cookies := range []string{
		"",
		"__Host-identity_session=" + accountSetSlotWire(9),
		"__Host-identity-account-slot-1=" + accountSetSlotWire(1),
		"__Host-identity-account-slot-8=" + accountSetSlotWire(8),
		"__Host-identity-account-slot-02=" + accountSetSlotWire(2),
		"__host-identity-account-slot-2=" + accountSetSlotWire(2),
		"__Host-identity-account-slot-3=" + accountSetSlotWire(3),
		"__Host-identity-account-set=unrelated-container-custody",
	} {
		r := httptest.NewRequest(http.MethodPost, "/account-set/select", nil)
		if cookies != "" {
			r.Header.Set("Cookie", cookies)
		}
		got, present, err := readAccountSetSlotCookie(decoder, r, 2)
		if err != nil || present || got != (session.Credential{}) {
			t.Fatal("missing selected slot did not remain distinct from invalid input or another cookie")
		}
	}
}

func TestReadAccountSetSlotCookieRejectsMalformedOrAmbiguousCustody(t *testing.T) {
	decoder := accountSetSlotDecoder(t)
	name := "__Host-identity-account-slot-3"
	valid := name + "=" + accountSetSlotWire(3)
	for _, scenario := range []struct {
		name   string
		mutate func(*http.Request)
	}{
		{"empty", func(r *http.Request) { r.Header.Set("Cookie", name+"=") }},
		{"short token", func(r *http.Request) { r.Header.Set("Cookie", name+"=not-a-session-token") }},
		{"malformed selected with other originals", func(r *http.Request) {
			r.Header.Set("Cookie", name+"=not-a-session-token; __Host-identity_session="+accountSetSlotWire(9)+"; __Host-identity-account-slot-1="+accountSetSlotWire(1))
		}},
		{"noncanonical token", func(r *http.Request) { r.Header.Set("Cookie", name+"="+strings.Repeat("A", 42)+"B") }},
		{"padded token", func(r *http.Request) { r.Header.Set("Cookie", valid+"=") }},
		{"quoted selected", func(r *http.Request) { r.Header.Set("Cookie", name+`="`+accountSetSlotWire(3)+`"`) }},
		{"trailing whitespace", func(r *http.Request) { r.Header.Set("Cookie", valid+" ") }},
		{"duplicate same line", func(r *http.Request) { r.Header.Set("Cookie", valid+"; "+valid) }},
		{"conflicting duplicate", func(r *http.Request) { r.Header.Set("Cookie", valid+"; "+name+"="+accountSetSlotWire(4)) }},
		{"duplicate lines", func(r *http.Request) { r.Header["Cookie"] = []string{valid, valid} }},
		{"duplicate header casing", func(r *http.Request) { r.Header["cookie"] = []string{valid} }},
		{"malformed sibling", func(r *http.Request) { r.Header.Set("Cookie", valid+"; preference=bad value") }},
		{"authorization alternative", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+accountSetSlotWire(9)) }},
		{"proxy authorization alternative", func(r *http.Request) { r.Header.Set("Proxy-Authorization", "Bearer "+accountSetSlotWire(9)) }},
		{"selected query alternative", func(r *http.Request) {
			r.URL.RawQuery = name + "=" + accountSetSlotWire(3)
			r.RequestURI = r.URL.RequestURI()
		}},
		{"canceled request", func(r *http.Request) {
			ctx, cancel := context.WithCancel(r.Context())
			cancel()
			*r = *r.WithContext(ctx)
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/account-set/select", nil)
			r.Header.Set("Cookie", valid)
			scenario.mutate(r)
			got, present, err := readAccountSetSlotCookie(decoder, r, 3)
			if err == nil || present || got != (session.Credential{}) {
				t.Fatal("invalid selected custody returned a credential or absence")
			}
		})
	}
}

func TestReadAccountSetSlotCookieRejectsInvalidSlotBeforeParsing(t *testing.T) {
	for _, slot := range []uint8{0, 9, 255} {
		t.Run(strconv.Itoa(int(slot)), func(t *testing.T) {
			name, err := accountSetSlotCookieName(slot)
			if !errors.Is(err, session.ErrInvalidInput) || name != "" {
				t.Fatal("invalid slot selected a cookie name")
			}
			got, present, err := readAccountSetSlotCookie(nil, nil, slot)
			if !errors.Is(err, session.ErrInvalidInput) || present || got != (session.Credential{}) {
				t.Fatal("invalid slot reached request parsing or retained custody")
			}
		})
	}
}
