package sessionhttp_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

const accountSetCookieName = "__Host-identity-account-set"

func accountSetBootstrapKey(t testing.TB) session.DigestKey {
	t.Helper()
	key, err := session.NewDigestKey(1, []byte(strings.Repeat("b", 32)))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func accountSetBrowserScope() session.SessionSetScope {
	return session.SessionSetScope{TenantID: "tenant-a", Audience: "reference", Origin: "https://tenant.example"}
}

func accountSetBrowserCodec(t testing.TB) *sessionhttp.AccountSetBrowserCookieCodec {
	t.Helper()
	codec, err := sessionhttp.NewAccountSetBrowserCookieCodec(accountSetBootstrapKey(t))
	if err != nil {
		t.Fatal(err)
	}
	return codec
}

func newAccountSetCookie(t *testing.T) (sessionhttp.AccountSetBrowserCookie, http.Cookie) {
	t.Helper()
	holder, err := accountSetBrowserCodec(t).New(accountSetBrowserScope())
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := holder.Cookie()
	if err != nil {
		t.Fatal(err)
	}
	return holder, cookie
}

func FuzzAccountSetBrowserCookiePreservesOnlySealedCustody(f *testing.F) {
	codec := accountSetBrowserCodec(f)
	key := accountSetBootstrapKey(f)
	scope := accountSetBrowserScope()
	bound := scope
	bound.ContainerID = base64.RawURLEncoding.EncodeToString([]byte("fixture-locator!"))
	secret := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("s", 32)))
	credential, err := session.ParseSessionSetCredential(secret)
	if err != nil {
		f.Fatal(err)
	}
	want, err := credential.Digest(key, bound)
	if err != nil {
		f.Fatal(err)
	}
	wire := bound.ContainerID + "." + secret + "." + base64.RawURLEncoding.EncodeToString(want.Sum[:])
	valid := accountSetCookieName + "=" + wire
	seed := httptest.NewRequest(http.MethodPost, "/account-set", nil)
	seed.Header.Set("Cookie", valid)
	if got, found, err := codec.Read(seed, scope); err != nil || !found || got.ContainerID != bound.ContainerID {
		f.Fatal("the deterministic sealed seed must reach successful parsing", err)
	}
	f.Add(valid)
	f.Add(accountSetCookieName + "=not-a-sealed-cookie")
	f.Add("another-cookie=value")
	f.Fuzz(func(t *testing.T, header string) {
		r := httptest.NewRequest(http.MethodPost, "/account-set", nil)
		r.Header.Set("Cookie", header)
		got, found, err := codec.Read(r, scope)
		if err != nil || !found {
			if found || got.ContainerID != "" || got.Credential != (session.SessionSetCredential{}) {
				t.Fatal("an absent or invalid cookie retained partial custody")
			}
			return
		}
		digest, err := got.Credential.Digest(key, bound)
		if err != nil || got.ContainerID != bound.ContainerID || digest != want {
			t.Fatal("accepted custody not issued for this browser scope")
		}
	})
}

func TestAccountSetBrowserCookieNewAndReadPreserveUntrustedCustody(t *testing.T) {
	holder, cookie := newAccountSetCookie(t)
	if cookie.Name != accountSetCookieName || !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" || cookie.SameSite != http.SameSiteStrictMode || cookie.MaxAge != 0 || !cookie.Expires.IsZero() || cookie.Partitioned {
		t.Fatal("container cookie weakened its fixed transient host-only scope")
	}
	if err := cookie.Valid(); err != nil || len(cookie.Value) != 110 || cookie.Value[:22] != holder.ContainerID || cookie.Value[22] != '.' || cookie.Value[66] != '.' {
		t.Fatal("container cookie framing is not canonical")
	}
	if _, err := identity.ParseSubjectID(holder.ContainerID); err != nil {
		t.Fatal("container locator is not a canonical subject ID")
	}
	bootstrapScope := accountSetBrowserScope()
	bootstrapScope.ContainerID = holder.ContainerID
	seal, err := holder.Credential.Digest(accountSetBootstrapKey(t), bootstrapScope)
	if err != nil || base64.RawURLEncoding.EncodeToString(seal.Sum[:]) != cookie.Value[67:] {
		t.Fatal("cookie seal did not use the dedicated native scope-bound digest")
	}
	r := httptest.NewRequest("POST", "/account-set", nil)
	r.Header.Set("Cookie", `other="safe"; `+cookie.Name+"="+cookie.Value)
	parsed, found, err := accountSetBrowserCodec(t).Read(r, accountSetBrowserScope())
	if err != nil || !found || parsed.ContainerID != holder.ContainerID {
		t.Fatal("new container cookie could not be structurally recovered")
	}
	key, err := session.NewDigestKey(1, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	scope := session.SessionSetScope{ContainerID: holder.ContainerID, TenantID: "tenant", Audience: "identity", Origin: "https://identity.example"}
	original, err := holder.Credential.Digest(key, scope)
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := parsed.Credential.Digest(key, scope)
	if err != nil || original != recovered {
		t.Fatal("structural parsing changed browser custody")
	}
	for _, value := range []sessionhttp.AccountSetBrowserCookie{holder, parsed} {
		if outgoing, err := value.Cookie(); err == nil || !reflect.DeepEqual(outgoing, http.Cookie{}) {
			t.Fatal("existing browser cookie was redelivered")
		}
	}
}

func TestAccountSetBrowserCookieNeverDisclosesThroughFormattingOrSerialization(t *testing.T) {
	holder, cookie := newAccountSetCookie(t)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		if formatted := fmt.Sprintf(verb, holder); strings.Contains(formatted, cookie.Value) || strings.Contains(formatted, cookie.Value[23:66]) || strings.Contains(formatted, holder.ContainerID) {
			t.Fatal("holder formatting disclosed browser custody")
		}
	}
	if data, err := json.Marshal(holder); !errors.Is(err, session.ErrSecretSerialization) || data != nil {
		t.Fatal("holder allowed JSON disclosure")
	}
	if data, err := holder.MarshalText(); !errors.Is(err, session.ErrSecretSerialization) || data != nil {
		t.Fatal("holder allowed text disclosure")
	}
}

func TestAccountSetBrowserCookieOnlyDeliversItsOriginalAllocation(t *testing.T) {
	holder, err := accountSetBrowserCodec(t).New(accountSetBrowserScope())
	if err != nil {
		t.Fatal(err)
	}
	copyOfHolder := holder
	other, err := accountSetBrowserCodec(t).New(accountSetBrowserScope())
	if err != nil {
		t.Fatal(err)
	}
	for _, altered := range []sessionhttp.AccountSetBrowserCookie{
		{},
		{ContainerID: holder.ContainerID, Credential: holder.Credential},
	} {
		if cookie, err := altered.Cookie(); err == nil || !reflect.DeepEqual(cookie, http.Cookie{}) {
			t.Fatal("forged holder emitted browser custody")
		}
	}
	holder.ContainerID = other.ContainerID
	if cookie, err := holder.Cookie(); err == nil || !reflect.DeepEqual(cookie, http.Cookie{}) {
		t.Fatal("changed locator emitted original custody")
	}
	holder = copyOfHolder
	holder.Credential = other.Credential
	if cookie, err := holder.Cookie(); err == nil || !reflect.DeepEqual(cookie, http.Cookie{}) {
		t.Fatal("changed credential emitted substituted custody")
	}
	if _, err := copyOfHolder.Cookie(); err != nil {
		t.Fatal("rejected holder mutation consumed original custody")
	}
	if cookie, err := copyOfHolder.Cookie(); !errors.Is(err, session.ErrTokenAlreadyRevealed) || !reflect.DeepEqual(cookie, http.Cookie{}) {
		t.Fatal("copy received a second delivery")
	}
}

func TestAccountSetBrowserCookieRejectsMalformedAndDuplicateInput(t *testing.T) {
	_, cookie := newAccountSetCookie(t)
	valid := cookie.Name + "=" + cookie.Value
	locator, credential, tag := cookie.Value[:22], cookie.Value[23:66], cookie.Value[67:]
	for _, scenario := range []struct {
		name  string
		lines []string
	}{
		{"empty", []string{""}},
		{"empty selected", []string{cookie.Name + "="}},
		{"short", []string{cookie.Name + "=" + cookie.Value[:109]}},
		{"long", []string{cookie.Name + "=" + cookie.Value + "A"}},
		{"oversized selected", []string{cookie.Name + "=" + strings.Repeat("A", 3800)}},
		{"missing separator", []string{cookie.Name + "=" + locator + "A" + credential + "." + tag}},
		{"extra separator", []string{cookie.Name + "=" + locator + ".." + credential[1:] + "." + tag}},
		{"zero locator", []string{cookie.Name + "=" + strings.Repeat("A", 22) + "." + credential + "." + tag}},
		{"noncanonical locator", []string{cookie.Name + "=" + strings.Repeat("A", 21) + "B." + credential + "." + tag}},
		{"noncanonical credential", []string{cookie.Name + "=" + locator + "." + strings.Repeat("A", 42) + "B." + tag}},
		{"missing tag separator", []string{cookie.Name + "=" + locator + "." + credential + "A" + tag}},
		{"noncanonical tag", []string{cookie.Name + "=" + locator + "." + credential + "." + strings.Repeat("A", 42) + "B"}},
		{"padding", []string{valid + "="}},
		{"quoted", []string{cookie.Name + `="` + cookie.Value + `"`}},
		{"trailing space", []string{valid + " "}},
		{"duplicate same line", []string{valid + "; " + valid}},
		{"duplicate lines", []string{valid, valid}},
		{"malformed sibling", []string{valid + "; other=bad value"}},
		{"trailing delimiter", []string{valid + ";"}},
		{"too many parts", []string{valid + strings.Repeat("; other=safe", 32)}},
		{"oversized envelope", []string{valid, "other=" + strings.Repeat("x", 16384)}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/account-set", nil)
			r.Header["Cookie"] = scenario.lines
			parsed, found, err := accountSetBrowserCodec(t).Read(r, accountSetBrowserScope())
			if err == nil || found || parsed.ContainerID != "" || parsed.Credential != (session.SessionSetCredential{}) {
				t.Fatal("malformed browser cookie returned custody or absence")
			}
		})
	}
	for _, mutate := range []func(*http.Request){
		func(r *http.Request) { r.Header["cookie"] = []string{valid} },
		func(r *http.Request) { r.Header.Set("Authorization", "Bearer forbidden") },
		func(r *http.Request) { r.Header.Set("Proxy-Authorization", "Bearer forbidden") },
		func(r *http.Request) { r.URL.RawQuery = cookie.Name + "=forbidden"; r.RequestURI = r.URL.RequestURI() },
	} {
		r := httptest.NewRequest("POST", "/account-set", nil)
		r.Header.Set("Cookie", valid)
		mutate(r)
		if parsed, found, err := accountSetBrowserCodec(t).Read(r, accountSetBrowserScope()); err == nil || found || parsed.ContainerID != "" {
			t.Fatal("ambiguous input returned browser custody")
		}
	}
}

func TestAccountSetBrowserCookieDistinguishesAbsenceFromInvalidRequests(t *testing.T) {
	for _, sibling := range []string{"", "other=safe", "__host-identity-account-set=safe"} {
		r := httptest.NewRequest("POST", "/account-set", nil)
		if sibling != "" {
			r.Header.Set("Cookie", sibling)
		}
		if parsed, found, err := accountSetBrowserCodec(t).Read(r, accountSetBrowserScope()); err != nil || found || parsed.ContainerID != "" {
			t.Fatal("genuine absence was not distinguished")
		}
	}
	if _, found, err := accountSetBrowserCodec(t).Read(nil, accountSetBrowserScope()); !errors.Is(err, identityhttp.ErrInvalidInput) || found {
		t.Fatal("nil request was treated as absent custody")
	}
	r := httptest.NewRequest("POST", "/account-set", nil)
	ctx, cancel := context.WithCancel(r.Context())
	cancel()
	if _, found, err := accountSetBrowserCodec(t).Read(r.WithContext(ctx), accountSetBrowserScope()); !errors.Is(err, context.Canceled) || found {
		t.Fatal("canceled extraction was treated as genuine absence")
	}
}

func TestAccountSetBrowserCookieSealRejectsClientChosenOrSubstitutedCustody(t *testing.T) {
	_, first := newAccountSetCookie(t)
	_, second := newAccountSetCookie(t)
	for _, value := range []string{
		first.Value[:67] + strings.Repeat("A", 43),
		second.Value[:22] + first.Value[22:],
		first.Value[:23] + second.Value[23:66] + first.Value[66:],
		first.Value[:67] + second.Value[67:],
		first.Value[:66],
	} {
		r := httptest.NewRequest("POST", "/account-set", nil)
		r.Header.Set("Cookie", accountSetCookieName+"="+value)
		if holder, found, err := accountSetBrowserCodec(t).Read(r, accountSetBrowserScope()); err == nil || found || holder.ContainerID != "" {
			t.Fatal("unsigned, modified or substituted browser custody accepted")
		}
	}
	for _, change := range []func(*session.SessionSetScope){
		func(s *session.SessionSetScope) { s.TenantID = "other" },
		func(s *session.SessionSetScope) { s.Audience = "other" },
		func(s *session.SessionSetScope) { s.Origin = "https://other.example" },
	} {
		scope := accountSetBrowserScope()
		change(&scope)
		r := httptest.NewRequest("POST", "/account-set", nil)
		r.AddCookie(&first)
		if holder, found, err := accountSetBrowserCodec(t).Read(r, scope); err == nil || found || holder.ContainerID != "" {
			t.Fatal("browser custody crossed exact server-selected scope")
		}
	}
	for _, version := range []uint32{1, 2} {
		material := "b"
		if version == 1 {
			material = "x"
		}
		key, err := session.NewDigestKey(version, []byte(strings.Repeat(material, 32)))
		if err != nil {
			t.Fatal(err)
		}
		codec, err := sessionhttp.NewAccountSetBrowserCookieCodec(key)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", "/account-set", nil)
		r.AddCookie(&first)
		if holder, found, err := codec.Read(r, accountSetBrowserScope()); err == nil || found || holder.ContainerID != "" {
			t.Fatal("wrong bootstrap key or key version accepted")
		}
	}
}

func TestAccountSetBrowserCookieCodecRejectsInvalidOwnerAndScope(t *testing.T) {
	if codec, err := sessionhttp.NewAccountSetBrowserCookieCodec(session.DigestKey{}); err == nil || codec != nil {
		t.Fatal("zero bootstrap key accepted")
	}
	for _, change := range []func(*session.SessionSetScope){
		func(s *session.SessionSetScope) { s.ContainerID = "AQEBAQEBAQEBAQEBAQEBAQ" },
		func(s *session.SessionSetScope) { s.TenantID = "" },
		func(s *session.SessionSetScope) { s.Audience = "" },
		func(s *session.SessionSetScope) { s.Origin = "http://tenant.example" },
		func(s *session.SessionSetScope) { s.Origin += "/path" },
	} {
		scope := accountSetBrowserScope()
		change(&scope)
		codec := accountSetBrowserCodec(t)
		if holder, err := codec.New(scope); err == nil || holder.ContainerID != "" {
			t.Fatal("invalid or client-selected allocation scope accepted")
		}
		if holder, found, err := codec.Read(httptest.NewRequest("POST", "/account-set", nil), scope); err == nil || found || holder.ContainerID != "" {
			t.Fatal("invalid scope was treated as genuine absence")
		}
	}
	for _, codec := range []*sessionhttp.AccountSetBrowserCookieCodec{nil, {}} {
		if holder, err := codec.New(accountSetBrowserScope()); err == nil || holder.ContainerID != "" {
			t.Fatal("unconfigured codec allocated custody")
		}
		if holder, found, err := codec.Read(httptest.NewRequest("POST", "/account-set", nil), accountSetBrowserScope()); err == nil || found || holder.ContainerID != "" {
			t.Fatal("unconfigured codec read custody")
		}
	}
}

func TestAccountSetBrowserCookieRejectsAbsoluteRequestURIEnvelope(t *testing.T) {
	_, cookie := newAccountSetCookie(t)
	r := httptest.NewRequest("POST", "https://tenant.example/account-set", nil)
	r.AddCookie(&cookie)
	holder, found, err := accountSetBrowserCodec(t).Read(r, accountSetBrowserScope())
	var invalid identityhttp.DecodeError
	if !errors.As(err, &invalid) || found || holder.ContainerID != "" || holder.Credential != (session.SessionSetCredential{}) {
		t.Fatal("absolute-form RequestURI envelope returned browser custody")
	}
}
