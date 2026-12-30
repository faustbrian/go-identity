package otphttp_test

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
)

func TestSendDeliveryLocalesAdmitTheirExactBounds(t *testing.T) {
	for _, row := range []struct {
		supported []string
		ok        bool
	}{
		{[]string{"en", "fi", "he", "de", "sv", "fr", "es", "it"}, true},
		{[]string{"en", "fi", "he", "de", "sv", "fr", "es", "it", "nl"}, false},
		{[]string{"en", "de-DE-x-aaaaaaaa-bbbbbbbb-ccccccc-d"}, true},
		{[]string{"en", "de-DE-x-aaaaaaaa-bbbbbbbb-cccccccc-d"}, false},
	} {
		c, base, _ := sendFixture(t)
		c.Service = &deliveryLocaleSendOwner{sendOwner: base}
		_, err := otphttp.SelectEmailSigninSendDeliveryLocales(c, row.supported)
		if row.ok != (err == nil) || !row.ok && !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("a delivery locale bound was applied wrongly", len(row.supported), row.supported[len(row.supported)-1], err)
		}
	}
}

func TestSendDeliveryLocalesReadTheLongestAcceptLanguage(t *testing.T) {
	for _, row := range []struct {
		header string
		want   []string
	}{
		{"fi" + strings.Repeat(" ", 4094), []string{"fi"}},
		{"fi" + strings.Repeat(" ", 4095), nil},
	} {
		c, base, r := sendFixture(t)
		owner := &deliveryLocaleSendOwner{sendOwner: base}
		c.Service = owner
		selected, err := otphttp.SelectEmailSigninSendDeliveryLocales(c, []string{"en", "fi"})
		if err != nil {
			t.Fatal(err)
		}
		h, err := otphttp.NewEmailSigninSendHandler(selected)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Accept-Language", row.header)
		status, out, _ := serveSend(t, h, r)
		if status != http.StatusAccepted || !out.Accepted || owner.calls != 1 || !slices.Equal(owner.locales, row.want) {
			t.Fatal("the delivery language bound was applied wrongly", len(row.header), status, owner.locales)
		}
	}
}
