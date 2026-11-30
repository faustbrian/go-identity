package passwordhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/password"
)

type signupCaptchaWork struct {
	*signupWork
	token string
}

func (s *signupCaptchaWork) Signup(ctx context.Context, r password.SignupRequest) (password.SignupResult, error) {
	s.token = string(r.CaptchaToken)
	return s.signupWork.Signup(ctx, r)
}

func TestSignupCaptchaIsSelectedAndExactlyBorrowed(t *testing.T) {
	const body = `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","email":"person@EXAMPLE.test","password":" synthetic-password ","callbackURL":""`
	const token = " synthetic-provider-captcha "
	for _, tc := range []struct {
		name, field string
		selected    bool
		want        int
	}{
		{"legacy", "", false, http.StatusOK},
		{"unselected token", `,"captchaToken":"` + token + `"`, false, http.StatusBadRequest},
		{"selected exact token", `,"captchaToken":"` + token + `"`, true, http.StatusOK},
		{"missing", "", true, http.StatusBadRequest},
		{"null", `,"captchaToken":null`, true, http.StatusBadRequest},
		{"empty", `,"captchaToken":""`, true, http.StatusBadRequest},
		{"not a string", `,"captchaToken":true`, true, http.StatusBadRequest},
		{"duplicate", `,"captchaToken":"abc","captchaToken":"def"`, true, http.StatusBadRequest},
		{"over 8192 UTF-8 bytes", `,"captchaToken":"` + strings.Repeat("é", 4097) + `"`, true, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c, work, device := newSignup(t)
			c.RequireCaptcha = tc.selected
			c.Network.Limits.MaximumBodyBytes = 16 << 10
			c.Network.Limits.MaximumDecodedBytes = 16 << 10
			native := &signupCaptchaWork{signupWork: work}
			c.Service = native
			r := signupRequest(f, device)
			r.Body = signupBody(r, body+tc.field+"}")
			w := serveSignup(t, c, r)
			if w.Code != tc.want || strings.Contains(w.Body.String(), token) {
				t.Fatalf("unexpected signup result: status %d", w.Code)
			}
			if tc.want != http.StatusOK {
				if work.calls != 0 || work.reads != 0 || f.rate.calls != 0 {
					t.Fatal("invalid CAPTCHA input reached native admission")
				}
				return
			}
			want := ""
			if tc.selected {
				want = token
			}
			if work.calls != 1 || native.token != want || !bytes.Equal(work.last.CaptchaToken, make([]byte, len(want))) {
				t.Fatal("handler changed borrowed CAPTCHA custody or retained it after return")
			}
		})
	}
	_, c, _, _ := newSignup(t)
	c.RequireCaptcha = true
	if h, err := passwordhttp.NewUsernameSignupHandler(c); err == nil || h != nil {
		t.Fatal("username signup accepted CAPTCHA option")
	}
}

func TestSignupCaptchaWireDocumentsOnlySelectedWriteOnlyField(t *testing.T) {
	for _, selected := range []bool{false, true} {
		_, c, _, _ := newSignup(t)
		c.RequireCaptcha = selected
		_, document := signupLocalizedDocument(t, c, nil)
		var doc struct {
			Paths map[string]map[string]struct {
				RequestBody struct {
					Content map[string]struct {
						Schema struct {
							Required   []string
							Properties map[string]struct{ WriteOnly bool }
						}
					}
				}
			}
		}
		if err := json.Unmarshal(document, &doc); err != nil {
			t.Fatal(err)
		}
		schema := doc.Paths["/v1/password/signup"]["post"].RequestBody.Content["application/json"].Schema
		field, present := schema.Properties["captchaToken"]
		required := false
		for _, name := range schema.Required {
			required = required || name == "captchaToken"
		}
		if present != selected || required != selected || field.WriteOnly != selected {
			t.Fatalf("selected CAPTCHA request contract mismatch: selected=%t", selected)
		}
	}
}
