//go:build integration

package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/jackc/pgx/v5"
)

type publicSendLocaleScenario struct {
	locales                  []string
	want                     string
	legacy, suppressed       bool
	englishOnly              bool
	rejectMissingTranslation bool
}

func TestPublicSendEmptyLocalesRetainsConfiguredTemplateFallback(t *testing.T) {
	for _, tc := range []struct {
		name     string
		scenario publicSendLocaleScenario
	}{
		{name: "legacy Send accepts English fallback", scenario: publicSendLocaleScenario{englishOnly: true, legacy: true, want: "en"}},
		{name: "nil request locales accepts the same fallback", scenario: publicSendLocaleScenario{englishOnly: true, want: "en"}},
		{name: "explicit Finnish still requires its translation", scenario: publicSendLocaleScenario{englishOnly: true, locales: []string{"fi", "en"}, rejectMissingTranslation: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Each case gets fresh native command/flow state. Reusing the
			// legacy key would only exercise retained replay, masking the bug.
			testPublicSendPostgresScenarioWithLocale(t, false, false, nil, nil, &tc.scenario)
		})
	}
}

func TestPublicSendNegotiatedLocaleNativePreAuthDeliveryAndReplay(t *testing.T) {
	for _, tc := range []struct {
		name     string
		scenario publicSendLocaleScenario
	}{
		{name: "Finnish", scenario: publicSendLocaleScenario{locales: []string{"fi", "en"}, want: "fi"}},
		{name: "explicit default", scenario: publicSendLocaleScenario{want: "en"}},
		{name: "old Send retains default", scenario: publicSendLocaleScenario{want: "en", legacy: true}},
		{name: "unknown destination is neutral", scenario: publicSendLocaleScenario{locales: []string{"fi"}, want: "fi", suppressed: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testPublicSendPostgresScenarioWithLocale(t, false, false, nil, nil, &tc.scenario)
		})
	}
}

func (s *publicSendLocaleScenario) configure(t *testing.T, config *SendConfig) {
	t.Helper()
	config.LocaleChain = []string{"en", "fi"}
	config.Templates = preparedSendTemplates("English {{.code}}")
	if !s.englishOnly {
		finnish := config.Templates[0]
		finnish.Locale, finnish.Subject, finnish.Body = "fi", "Kirjautuminen", "Suomi {{.code}}"
		config.Templates = append(config.Templates, finnish)
	}
	profile, checks, err := config.Policy.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	profile.Purpose = otp.PurposeSignin
	codeProfile, err := otp.NewCodeProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	config.Policy, err = otp.NewAttemptPolicy(codeProfile, checks)
	if err != nil {
		t.Fatal(err)
	}
}

func (s *publicSendLocaleScenario) run(t *testing.T, ctx context.Context, db *pgx.Conn, service *SendService, config SendConfig, crypto *envelope.Service, request otp.SendRequest) {
	t.Helper()
	request.Caller = request.Caller.Clone()
	request.Caller.Request.Subject.Kind = authorization.SubjectServiceAccount
	request.Caller.Request.Subject.ID = "AAAAAAAAAAAAAAAAAAAAAw"
	var err error
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("public-native-localized-signin"))
	if err != nil {
		t.Fatal(err)
	}
	if s.suppressed {
		request.Destination, err = otp.NewDestinationInput("missing@example.invalid")
		if err != nil {
			t.Fatal(err)
		}
	}
	if request.UserID != "" {
		t.Fatal("public locale scenario unexpectedly has an authenticated subject")
	}
	sender, available := any(service).(publicLocaleSender)
	if !available && !s.legacy {
		// Exercise the genuine current public path as the behavioral baseline.
		// This branch intentionally fails too; it is not a supported fallback.
		t.Error("native public Send has no per-request negotiated-locale entry")
	}
	send := service.Send
	if available && !s.legacy {
		send = func(ctx context.Context, r otp.SendRequest) (otp.SendResult, error) {
			return sender.SendWithLocales(ctx, r, s.locales)
		}
	}
	if available && !s.legacy {
		for name, locales := range map[string][]string{
			"too many":     {"en", "fi", "en", "fi", "en", "fi", "en", "fi", "en"},
			"too long":     {strings.Repeat("a", 36)},
			"duplicate":    {"fi", "fi"},
			"unsupported":  {"de"},
			"noncanonical": {"FI"},
			"empty entry":  {""},
		} {
			t.Run(name, func(t *testing.T) {
				before := publicSendLocaleSnapshot(t, ctx, db)
				result, err := sender.SendWithLocales(ctx, request, locales)
				if !errors.Is(err, ErrInvalidCommand) || result != (otp.SendResult{}) || publicSendLocaleSnapshot(t, ctx, db) != before {
					t.Fatal("invalid locale input changed native state or exposed identifying output")
				}
			})
		}
	}
	result, err := send(ctx, request)
	if s.rejectMissingTranslation {
		// Template eligibility fails inside native admission, whose public
		// coordinator boundary redacts internal errors as unavailable.
		if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("explicit language silently fell through to another template")
		}
		var effects int
		if err := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM otp_store.challenges)+(SELECT count(*) FROM identity.delivery_intents)`).Scan(&effects); err != nil || effects != 0 {
			t.Fatal("missing explicit translation produced issuance or delivery", err)
		}
		return
	}
	if err != nil || result.CommandID == "" || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native anonymous pre-auth email signin was not accepted", err)
	}
	var challenges, decoys, deliveries int
	if err := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM otp_store.challenges WHERE NOT decoy),(SELECT count(*) FROM otp_store.challenges WHERE decoy),(SELECT count(*) FROM identity.delivery_intents)`).Scan(&challenges, &decoys, &deliveries); err != nil {
		t.Fatal(err)
	}
	// A suppressed send keeps one never-delivered decoy instead.
	want, wantDecoys := 1, 0
	if s.suppressed {
		want, wantDecoys = 0, 1
	}
	if challenges != want || deliveries != want || decoys != wantDecoys {
		t.Fatal("native acceptance changed issuance or suppression semantics")
	}
	if !s.suppressed {
		message := persistedSendMessage(t, ctx, db)
		prefix := "English "
		if s.want == "fi" {
			prefix = "Suomi "
		}
		if message.Locale != s.want || !strings.HasPrefix(message.Body, prefix) || len(strings.TrimPrefix(message.Body, prefix)) != 6 || message.Address != request.Destination.Value() {
			t.Fatal("actual retained signin delivery did not use the selected language and original destination")
		}
	}
	before := publicSendLocaleSnapshot(t, ctx, db)
	// An independent service instance has no invocation-local selection left.
	restarted, err := NewSendService(service.pool, config, crypto)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	retryLocales := []string{"en"}
	if s.want == "en" {
		retryLocales = []string{"fi"}
	}
	for _, candidate := range []*SendService{service, restarted} {
		again, err := candidate.Send(ctx, request)
		if err != nil || again != result {
			t.Fatal("default Send failed to replay the original localized issuance", err)
		}
		if localized, ok := any(candidate).(publicLocaleSender); ok {
			again, err = localized.SendWithLocales(ctx, request, retryLocales)
			if err != nil || again != result {
				t.Fatal("display-only locale change did not replay the original command", err)
			}
			changed := request
			changed.Device = "another-device"
			conflict, err := localized.SendWithLocales(ctx, changed, retryLocales)
			var classified identity.ConflictError
			if !errors.As(err, &classified) || conflict.Outcome != identity.CommitOutcomeConflict {
				t.Fatal("locale entry weakened existing semantic intent conflicts")
			}
		}
		if publicSendLocaleSnapshot(t, ctx, db) != before {
			t.Fatal("retry changed original challenge, encrypted delivery, or accepted effect counts")
		}
	}
}

func publicSendLocaleSnapshot(t *testing.T, ctx context.Context, db *pgx.Conn) string {
	t.Helper()
	var snapshot string
	if err := db.QueryRow(ctx, `SELECT jsonb_build_object(
 'challenges',(SELECT jsonb_agg(to_jsonb(c) ORDER BY challenge_id) FROM otp_store.challenges c),
 'deliveries',(SELECT jsonb_agg(to_jsonb(d) ORDER BY effect_index) FROM identity.delivery_intents d),
 'audits',(SELECT count(*) FROM audit.records),
 'lifecycle',(SELECT count(*) FROM public.identity_outbox_bindings))::text`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}
