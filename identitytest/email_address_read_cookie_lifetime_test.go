package identitytest

import (
	"net/url"
	"testing"
)

func TestIdentitytestEmailAddressCookieCopyEndsWithRequestOwner(t *testing.T) {
	const origin = "https://127.0.0.1:12345"
	endpoint, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	fixture := cookieRefreshTestRequest(t, origin, false).Session
	var copy CookieJar
	t.Run("request owner", func(t *testing.T) {
		copy, err = emailAddressReadCookieJar(t, t.Context(), endpoint, &fixture)
		if err != nil || len(copy.Cookies(endpoint)) != 1 {
			t.Fatal("request owner did not own a live isolated cookie copy", err)
		}
	})
	if len(copy.Cookies(endpoint)) != 0 || len(copy.OriginalCookies()) != 0 {
		t.Fatal("request cleanup left the email reader's cookie copy live")
	}
	parent, err := IdentitytestCookies(t.Context(), IdentitytestCookiesRequest{Session: fixture})
	if err != nil || len(parent.Jar.Cookies(endpoint)) != 1 {
		t.Fatal("request cleanup invalidated its borrower's original fixture", err)
	}
}
