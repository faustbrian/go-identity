package oauthserverhttp

import (
	"html/template"
	"io"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const logoutConfirmPath = "/oauth2/end-session/continue"

var logoutConfirmation = template.Must(template.New("oidc-logout-confirmation").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Sign out</title></head>
<body><main><h1>Sign out?</h1><p>Confirm to end your current session at this issuer.</p>
<form method="post" action="` + logoutConfirmPath + `">
<input type="hidden" name="continuation" value="{{.Continuation}}">
<input type="hidden" name="csrf" value="{{.Synchronizer}}">
<button type="submit">Sign out</button>
</form></main></body></html>`))

// Only the issuer's framed-out, no-store landing may render this page. The
// explicit submit sends the original synchronizer to the same issuer, never to
// the RP. RP fields remain inside the sealed continuation until confirmation.
func writeLogoutConfirmation(dst io.Writer, continuation string, current session.CSRFToken) error {
	if dst == nil || len(continuation) == 0 || len(continuation) > logoutMaximumContinuation {
		return identityhttp.ErrInvalidInput
	}
	synchronizer, err := current.Reveal()
	if err != nil {
		return identityhttp.ErrInvalidInput
	}
	return logoutConfirmation.Execute(dst, struct {
		Continuation, Synchronizer string
	}{continuation, synchronizer})
}
