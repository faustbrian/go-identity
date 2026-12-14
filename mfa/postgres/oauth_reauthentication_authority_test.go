package mfapostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func oauthReauthenticationFactorSession(t testing.TB) session.Session {
	t.Helper()
	spec, err := passkeyFactorSession(t).Bindings()
	if err != nil {
		t.Fatal(err)
	}
	vector, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	vector.Passkey = session.OptionalAuthorityBinding{}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	spec.Authentication.Proof.Method = "oauth"
	spec.Authentication.Proof.Assurance = auth.AssuranceSingleFactor
	spec.Authentication.CredentialID = "provider-account"
	record, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func TestOAuthReauthenticationFactorsRequireOriginalWork(t *testing.T) {
	record := oauthReauthenticationFactorSession(t)
	if err := RequireOAuthReauthenticationFactors(nil, kernel.Work{}, nil, record); err == nil {
		t.Fatal("nil caller acquired factor authority")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := RequireOAuthReauthenticationFactors(ctx, kernel.Work{}, nil, record); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation was lost", err)
	}
	expired, stop := context.WithDeadline(t.Context(), time.Unix(1, 0))
	defer stop()
	if err := RequireOAuthReauthenticationFactors(expired, kernel.Work{}, nil, record); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("original caller deadline was lost", err)
	}
	if err := RequireOAuthReauthenticationFactors(t.Context(), kernel.Work{}, nil, record); err == nil {
		t.Fatal("unowned Work acquired factor authority")
	}
	if err := RequireOAuthReauthenticationFactors(t.Context(), kernel.Work{}, nil, session.Session{}); err == nil {
		t.Fatal("missing original session inferred known-empty factors")
	}
}

func TestOAuthReauthenticationFactorsRetainOAuthSessionGeneration(t *testing.T) {
	record := oauthReauthenticationFactorSession(t)
	spec, version, err := oauthSessionFactors(record)
	if err != nil || version != 1 || spec.Authentication.Proof.Method != "oauth" {
		t.Fatal("valid original OAuth session lost its retained generation", err)
	}
	if _, _, err := oauthSessionFactors(passkeyFactorSession(t)); err == nil {
		t.Fatal("passkey session acquired known-empty OAuth eligibility")
	}
	for _, mode := range []string{"password", "stronger-assurance", "passkey-authority", "missing-factor-authority", "foreign-factor-key"} {
		t.Run(mode, func(t *testing.T) {
			candidate, err := record.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			vector, err := candidate.Authority.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "password":
				candidate.Authentication.Proof.Method = "password"
			case "stronger-assurance":
				candidate.Authentication.Proof.Assurance = auth.AssuranceMultiFactor
			case "passkey-authority":
				vector.Passkey = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "passkey:rp:user", Version: 1}}
			case "missing-factor-authority":
				vector.Factor = session.OptionalAuthorityBinding{}
			case "foreign-factor-key":
				vector.Factor.Binding.ScopeKey = "foreign-factor-scope"
			}
			candidate.Authority, err = session.NewAuthoritySnapshot(vector)
			if err != nil {
				t.Fatal(err)
			}
			foreign, err := session.NewSession(candidate)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := oauthSessionFactors(foreign); err == nil {
				t.Fatal("incompatible original record acquired known-empty OAuth eligibility")
			}
		})
	}
}
