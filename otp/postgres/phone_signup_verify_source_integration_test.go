//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	bearer "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

var _ phone.SignupVerifier = (*PhoneSignupVerifyService)(nil)

func TestPhoneSignupVerifySourcePostgresOriginalAndDenials(t *testing.T) {
	for _, mode := range []string{"original", "suppressed"} {
		t.Run(mode, func(t *testing.T) {
			ctx, db, pool, config, crypto := phoneSignupSendDatabaseFixture(t)
			numbers, err := phone.NewNumberPolicy(phone.NumberPolicySpec{Profile: phone.CurrentNumberProfile(), MaximumInputBytes: 128})
			if err != nil {
				t.Fatal(err)
			}
			if mode == "suppressed" {
				if _, err := db.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('AAAAAAAAAAAAAAAAAAAAAQ','existing-customer','active',1);
INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version)
VALUES('AAAAAAAAAAAAAAAAAAAAAQ','existing-customer','pending-phone','phone','+358401234567',false,false,1,1,1)`); err != nil {
					t.Fatal(err)
				}
			}
			sink, err := auditpg.New(pool.Raw(), auditpg.Config{})
			if err != nil {
				t.Fatal(err)
			}
			config.Risk, _ = phoneSignupSendRisk(t, sink, nil)
			sender, err := NewPhoneSignupSendService(pool, PhoneSignupSendConfig{Send: config, Numbers: numbers,
				Domain: kernel.PhoneEnrollmentDomainConfig{NormalizationProfile: numbers.Profile().ID, NormalizationVersion: numbers.Profile().Version,
					CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: {1}}, ReuseCooldown: time.Hour}}, crypto)
			if err != nil {
				t.Fatal(err)
			}
			if err := sender.Initialize(ctx); err != nil {
				t.Fatal(err)
			}
			key, _ := session.NewDigestKey(11, bytes.Repeat([]byte{0x79}, 32))
			csrf, _ := session.NewCSRFKey(12, bytes.Repeat([]byte{0x7a}, 32))
			cookiePolicy, _ := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
			service, err := NewPhoneSignupVerifyService(sender, SigninConfig{Coordinator: config.Coordinator, CurrentAttemptKeyVersion: 7,
				Session: sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second},
				Profile: sessionpg.OTPAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "service-a"},
				Issuer:  session.IssuerConfig{Clock: clock.System{}, MaximumDuration: 3 * time.Second, LookupKey: key, TokenSize: 32, Cookie: cookiePolicy}, CSRFKey: csrf})
			if err != nil {
				t.Fatal("native signup verification composition", err)
			}
			flowID, _ := identity.NewPreAuthTransactionID()
			cookie := bearer.NewBearerCredential("VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVU")
			var now time.Time
			if err := db.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				t.Fatal(err)
			}
			number, _ := numbers.Canonicalize(ctx, "+358401234567")
			original := session.PreAuthTransactionSpec{Binding: session.PreAuthBinding{ID: flowID, Intent: session.PreAuthIntent{TenantID: "AAAAAAAAAAAAAAAAAAAAAQ", Action: "identity.phone.verify",
				Origin: "https://identity.test", Nonce: [32]byte{1}, Remember: rememberPolicyForNativeSignup(t), PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion},
				IssuedAt: now.UTC().Truncate(time.Microsecond), ExpiresAt: now.UTC().Truncate(time.Microsecond).Add(5 * time.Minute)}, Cookie: session.TokenDigest{KeyVersion: 3}, Version: 1}
			original.Binding.Intent.IdentifierBinding, _ = phone.SignupIdentifierBinding(number, "AAAAAAAAAAAAAAAAAAAAAQ", config.IdentifierKey[:])
			preauth, _ := newPreAuthProfile(config.Store.PreAuth, config.Store.PreAuthCookieKeys)
			admissionInsert(t, ctx, db, preauth, phoneSignupOriginalWithCookie(t, original, cookie))
			flow, _ := otp.NewPreAuthSendFlow(flowID, cookie)
			idempotency, _ := identity.NewIdempotencyKey([]byte("native-signup-source"))
			destination, _ := otp.NewDestinationInput("+358401234567")
			caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: "AAAAAAAAAAAAAAAAAAAAAQ", Action: "identity.phone.send-verification",
				Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AAAAAAAAAAAAAAAAAAAAAw"}, Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.phone.send-verification"}}}
			sent, err := sender.Send(ctx, otp.SendRequest{TenantID: "AAAAAAAAAAAAAAAAAAAAAQ", Caller: caller, Flow: flow, Channel: otp.ChannelSMS, Purpose: otp.PurposePhoneVerification,
				Destination: destination, TargetID: "identity.phone.verify", Network: "192.0.2.8", Device: "signup-browser", IdempotencyKey: idempotency})
			if err != nil || sent.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("original signup Send did not commit", err)
			}
			var reader phone.SignupVerifier = service
			caller.Request.Action = "identity.phone.verify"
			caller.Request.Resource = authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(flowID)}
			request := phone.SignupVerifySourceRequest{TenantID: "AAAAAAAAAAAAAAAAAAAAAQ", Caller: caller, Flow: flow, SendCommandID: sent.CommandID}
			snapshot := func() []byte {
				t.Helper()
				var wire []byte
				if err := db.QueryRow(ctx, `SELECT jsonb_build_array(
(SELECT jsonb_agg(to_jsonb(c) ORDER BY challenge_id) FROM otp_store.challenges c),
(SELECT jsonb_agg(to_jsonb(p) ORDER BY flow_id) FROM session_store.preauth_transactions p),
(SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity.users),
(SELECT count(*) FROM identity.identifiers),(SELECT count(*) FROM identity.delivery_intents),
(SELECT count(*) FROM session_store.sessions),(SELECT count(*) FROM audit.records),(SELECT count(*) FROM public.outbox_messages))`).Scan(&wire); err != nil {
					t.Fatal(err)
				}
				return wire
			}
			before := snapshot()
			result, err := reader.ResolvePhoneSignupVerifySource(ctx, request)
			if mode == "suppressed" {
				if _, bindingErr := result.Bindings(); err == nil || bindingErr == nil {
					t.Fatal("neutral suppressed signup disclosed original source")
				}
			} else {
				var state []json.RawMessage
				var challenges []struct {
					ChallengeID string    `json:"challenge_id"`
					IssuedAt    time.Time `json:"issued_at"`
					ExpiresAt   time.Time `json:"expires_at"`
				}
				if err := json.Unmarshal(before, &state); err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(state[0], &challenges); err != nil || len(challenges) != 1 {
					t.Fatal("original Send did not retain one challenge", err)
				}
				challenge := challenges[0]
				b, bindingErr := result.Bindings()
				if err != nil || bindingErr != nil || b.TenantID != request.TenantID || b.PreAuthTransactionID != flowID || b.SendCommandID != sent.CommandID ||
					b.ChallengeID != challenge.ChallengeID || b.Channel != otp.ChannelSMS || b.Purpose != otp.PurposePhoneVerification || !b.Signup ||
					!b.IssuedAt.Equal(challenge.IssuedAt) || !b.ExpiresAt.Equal(challenge.ExpiresAt) {
					t.Fatal("source lost original pre-auth, Send/challenge identity, SMS signup provenance or absolute validity", err, bindingErr)
				}
				if strings.Contains(fmt.Sprintf("%+v", result), string(flowID)) || strings.Contains(fmt.Sprintf("%+v", result), string(sent.CommandID)) {
					t.Fatal("source formatting disclosed original identity")
				}
				if _, err := json.Marshal(result); err == nil {
					t.Fatal("source serialized original projection")
				}
				repeated, err := reader.ResolvePhoneSignupVerifySource(ctx, request)
				repeatedBindings, repeatedErr := repeated.Bindings()
				if err != nil || repeatedErr != nil || repeatedBindings != b {
					t.Fatal("repeated discovery changed the original source or renewed its lifetime", err, repeatedErr)
				}
				cancelled, stop := context.WithCancel(ctx)
				stop()
				out, err := reader.ResolvePhoneSignupVerifySource(cancelled, request)
				if _, bindingErr := out.Bindings(); err == nil || bindingErr == nil {
					t.Fatal("cancelled discovery disclosed source")
				}
				out, err = reader.ResolvePhoneSignupVerifySource(nil, request)
				if _, bindingErr := out.Bindings(); err == nil || bindingErr == nil {
					t.Fatal("nil-context discovery disclosed source")
				}
				for _, denial := range []string{"wrong-cookie", "wrong-send", "wrong-flow", "foreign-tenant", "wrong-actor", "wrong-subject", "wrong-action"} {
					t.Run(denial, func(t *testing.T) {
						selected := request
						switch denial {
						case "wrong-cookie":
							selected.Flow, _ = otp.NewPreAuthSendFlow(flowID, bearer.NewBearerCredential("WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWU"))
						case "wrong-send":
							selected.SendCommandID, _ = identity.NewCommandID()
						case "wrong-flow":
							other, _ := identity.NewPreAuthTransactionID()
							selected.Flow, _ = otp.NewPreAuthSendFlow(other, cookie)
							selected.Caller.Request.Resource.ID = authorization.ResourceID(other)
						case "foreign-tenant":
							selected.TenantID, selected.Caller.Request.Tenant = "AAAAAAAAAAAAAAAAAAAAAg", "AAAAAAAAAAAAAAAAAAAAAg"
						case "wrong-actor":
							selected.Caller.Request.Subject.ID = "AAAAAAAAAAAAAAAAAAAAAg"
						case "wrong-subject":
							selected.Caller.Request.Subject.Kind = authorization.SubjectUser
						case "wrong-action":
							selected.Caller.Request.Action = "identity.phone.signin"
						}
						out, err := reader.ResolvePhoneSignupVerifySource(ctx, selected)
						if _, bindingErr := out.Bindings(); err == nil || bindingErr == nil {
							t.Fatal("mismatched original selection disclosed source")
						}
					})
				}
			}
			if !bytes.Equal(before, snapshot()) {
				t.Fatal("code-free source resolution changed native challenges, pre-auth, commands or effects")
			}
			if mode == "original" {
				if _, err := db.Exec(ctx, `UPDATE identity.tenant_authorities SET version=version+1`); err != nil {
					t.Fatal(err)
				}
				before = snapshot()
				out, err := reader.ResolvePhoneSignupVerifySource(ctx, request)
				if _, bindingErr := out.Bindings(); err == nil || bindingErr == nil {
					t.Fatal("stale original directory authority disclosed source")
				}
				if !bytes.Equal(before, snapshot()) {
					t.Fatal("stale source denial changed native state")
				}
			}
		})
	}
}
