package risk

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCaptchaIssueObservingClassifiesSecretVerifierDenials(t *testing.T) {
	for name, tc := range map[string]struct {
		outcome   CaptchaOutcome
		fail      error
		lateClock bool
		cause     bool
	}{
		"provider rejection": {outcome: CaptchaRejected},
		"provider error":     {outcome: CaptchaSolved, fail: errors.New("synthetic provider outage"), cause: true},
		"issuer timeout":     {outcome: CaptchaSolved, lateClock: true, cause: true},
	} {
		t.Run(name, func(t *testing.T) {
			now := testContext().Now
			executor := captchaExecutor{resolve: captchaMissing, execute: func(context.Context, CaptchaEvidenceIssue) (CaptchaEvidenceExecution, error) {
				t.Fatal("denied verification reached execution")
				return CaptchaEvidenceExecution{}, nil
			}}
			c, profile := secretVerifierFixture(t, &now, executor)
			verify := func(_ context.Context, r CaptchaVerificationRequest) (CaptchaObservation, error) {
				if tc.lateClock {
					now = now.Add(c.Timeout)
				}
				return CaptchaObservation{Flow: r.Flow, CommandID: r.CommandID, Provider: profile.Provider, Site: profile.Site, APIProfile: profile.APIProfile, ConfigurationVersion: profile.ConfigurationVersion, API: profile.API, Version: profile.Version, Tier: profile.Tier, Outcome: tc.outcome, Hostname: CaptchaString{Available: true, Value: profile.Hostnames[0]}, Action: CaptchaString{Available: true, Value: profile.ExpectedAction}, ScoreAvailable: true, Score: 0.9, ChallengeTime: now.Add(-time.Second), ObservedAt: now, ExpiresAt: now.Add(time.Minute)}, tc.fail
			}
			secret, err := c.Keys[0].BindCaptchaSecretVerifier(&secretFixtureOwner{profile, []byte("synthetic-provider-secret"), verify})
			if err != nil {
				t.Fatal(err)
			}
			c.SecretVerifier = secret
			issuer, err := NewCaptchaEvidenceIssuer(c)
			if err != nil {
				t.Fatal(err)
			}
			token := []byte("synthetic-provider-token")
			intent, err := issuer.Prepare(captchaRequest(t), token)
			if err != nil {
				t.Fatal(err)
			}
			observed := 0
			var outcome CaptchaOutcome
			var cause error
			result, _ := issuer.IssueObserving(context.Background(), intent, token, func(o CaptchaObservation, err error) {
				observed++
				outcome, cause = o.Outcome, err
			})
			if result.Outcome != EvidenceDenied || observed != 1 || (cause != nil) != tc.cause {
				t.Fatal("secret verifier denial was not observed with its class", result.Outcome, observed, cause)
			}
			if !tc.cause && outcome != CaptchaRejected {
				t.Fatal("provider rejection lost its observation", outcome)
			}
		})
	}
	if _, err := (CaptchaEvidenceIssuer{}).IssueObserving(context.Background(), CaptchaEvidenceIntent{}, nil, nil); err == nil {
		t.Fatal("missing observer accepted")
	}
}

func TestCaptchaDenialOutageSeparatesProviderAnswers(t *testing.T) {
	invalid := errors.New("synthetic adapter rejection")
	for name, tc := range map[string]struct {
		o      CaptchaObservation
		cause  error
		outage bool
	}{
		"adapter rejection with its error": {CaptchaObservation{Outcome: CaptchaRejected}, invalid, false},
		"binding mismatch":                 {CaptchaObservation{Outcome: CaptchaBindingMismatch}, invalid, false},
		"solved but refused by policy":     {CaptchaObservation{Outcome: CaptchaSolved}, nil, false},
		"deadline after solve":             {CaptchaObservation{Outcome: CaptchaSolved}, context.DeadlineExceeded, true},
		"cancelled":                        {CaptchaObservation{Outcome: CaptchaRejected}, context.Canceled, true},
		"clock failure":                    {CaptchaObservation{Outcome: CaptchaSolved}, ErrInvalidContext, true},
		"provider unavailable":             {CaptchaObservation{Outcome: CaptchaUnavailable}, invalid, true},
		"malformed":                        {CaptchaObservation{Outcome: CaptchaMalformed}, nil, true},
		"throttled":                        {CaptchaObservation{Outcome: CaptchaThrottled}, nil, true},
		"no observation":                   {CaptchaObservation{}, invalid, true},
	} {
		if got := CaptchaDenialOutage(tc.o, tc.cause); got != tc.outage {
			t.Fatal(name, got)
		}
	}
}
