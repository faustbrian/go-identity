package magiclink_test

import (
	"strings"
	"testing"
)

func TestRequestDeliveryLocalesAreBoundedTransportInput(t *testing.T) {
	r := requestInput(t)
	for _, locales := range [][]string{nil, {}, {"fi", "en"}, {"zh-Hant-TW"}} {
		r.DeliveryLocales = locales
		if err := r.Validate(); err != nil {
			t.Fatal("bounded pre-negotiated locale chain denied", err)
		}
	}
	for _, locales := range [][]string{{""}, {"fi", "fi"}, {"fi;q=1"}, {"*"}, {"fi\r\n"}, {"ä"}, {strings.Repeat("a", 36)}, {"en", "fi", "sv", "da", "de", "fr", "es", "it", "pt"}} {
		r.DeliveryLocales = locales
		if r.Validate() == nil {
			t.Fatal("malformed or unbounded locale chain admitted")
		}
	}
}
