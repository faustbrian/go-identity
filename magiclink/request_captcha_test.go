package magiclink_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/magiclink"
)

func TestCaptchaRequestPreservesBoundedOpaqueChallenge(t *testing.T) {
	request := requestInput(t)
	for _, token := range [][]byte{[]byte("opaque provider response"), []byte(" response\twith space "), bytes.Repeat([]byte("x"), 8192)} {
		original := bytes.Clone(token)
		input := magiclink.CaptchaRequest{Request: request, CaptchaToken: token}
		if err := input.Validate(); err != nil || !bytes.Equal(input.CaptchaToken, original) {
			t.Fatal("bounded challenge changed or denied", err)
		}
	}
	for _, token := range [][]byte{nil, {}, bytes.Repeat([]byte("x"), 8193), {0xff}} {
		if (magiclink.CaptchaRequest{Request: request, CaptchaToken: token}).Validate() == nil {
			t.Fatal("missing, invalid or unbounded challenge admitted")
		}
	}
	input := magiclink.CaptchaRequest{Request: request, CaptchaToken: []byte("synthetic-opaque-challenge")}
	if _, err := json.Marshal(input); err == nil {
		t.Fatal("challenge exported")
	}
	if _, err := input.MarshalText(); err == nil {
		t.Fatal("challenge exported as text")
	}
	if strings.Contains(fmt.Sprintf("%+v", input), "synthetic-opaque-challenge") || strings.Contains(input.LogValue().String(), "synthetic-opaque-challenge") {
		t.Fatal("challenge disclosed by diagnostics")
	}
	input.Request.PreAuthID = ""
	if input.Validate() == nil {
		t.Fatal("challenge substituted for original browser flow")
	}
}
