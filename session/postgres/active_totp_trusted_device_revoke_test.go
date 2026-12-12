package postgres

import (
	"context"
	"testing"

	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/session"
)

func TestTrustedDeviceRevokePrimaryRejectsMissingOwnersAndMalformedInput(t *testing.T) {
	for _, test := range []struct {
		name   string
		source *PasswordActiveTOTPPrimarySource
		ctx    context.Context
	}{
		{
			name: "nil source",
			ctx:  t.Context(),
		},
		{
			name:   "missing session owner",
			source: &PasswordActiveTOTPPrimarySource{},
			ctx:    t.Context(),
		},
		{
			name:   "malformed request before native session read",
			source: &PasswordActiveTOTPPrimarySource{sessions: &session.SessionService{}},
			ctx:    t.Context(),
		},
		{
			name:   "nil context",
			source: &PasswordActiveTOTPPrimarySource{sessions: &session.SessionService{}},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := mfa.TrustedDeviceRevokeRequest{}
			primary, observed, err := test.source.PrepareTrustedDeviceRevoke(test.ctx, request)
			if err != session.ErrInvalidSessionCommand || primary != nil || observed.Authenticated {
				t.Fatal("invalid trusted-device revoke preparation returned primary custody", err)
			}
			primary, err = test.source.RestoreTrustedDeviceRevoke(test.ctx, request, []byte("{}"))
			if err != session.ErrInvalidSessionCommand || primary != nil {
				t.Fatal("invalid trusted-device revoke restoration returned primary custody", err)
			}
		})
	}
}
