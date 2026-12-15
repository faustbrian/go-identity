//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func TestOTPMetadataReadsNativeSelfKeysWithoutMutation(t *testing.T) {
	f := setupNativeConsumer(t)
	config := metadataPolicy(t, f.config, metadataConsumerPolicy{base: &baselineEvaluator{}})
	owner, err := apikeypg.NewService(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	installMetadataPages(t, f, false)
	first := metadataIssue(t, f, owner, f.caller, "otp-metadata-first")
	second := metadataIssue(t, f, owner, f.caller, "otp-metadata-second")
	other, _ := f.register()
	foreign := metadataIssue(t, f, owner, other, "otp-metadata-other-owner")
	caller, selected := metadataOTPSessionFixture(t, f, session.CredentialBearer)
	reader, err := newOTPMetadataReader(owner, selected)
	if err != nil {
		t.Fatal("construct explicit native OTP metadata reader", err)
	}
	before := metadataState(t, f)
	got, err := reader.Get(f.ctx, apikey.GetRequest{Authentication: caller, KeyID: first.ID})
	if err != nil || got.Record.ID != first.ID || got.Record.Owner.Spec().UserID != f.user || got.Record.Name != first.Name {
		t.Fatal("original OTP bearer could not read its own issued key metadata", err)
	}
	want := []apikey.KeyID{first.ID, second.ID}
	slices.Sort(want)
	page, err := reader.List(f.ctx, apikey.ListRequest{Authentication: caller, Limit: 1})
	if err != nil || len(page.Records) != 1 || page.Records[0].ID != want[0] || page.NextCursor == "" {
		t.Fatal("OTP self metadata did not return the bounded first page", err)
	}
	restarted, err := newOTPMetadataReader(owner, selected)
	if err != nil {
		t.Fatal(err)
	}
	last, err := restarted.List(f.ctx, apikey.ListRequest{Authentication: caller, Cursor: page.NextCursor, Limit: 1})
	if err != nil || len(last.Records) != 1 || last.Records[0].ID != want[1] || last.NextCursor != "" {
		t.Fatal("reconstructed OTP reader lost its scoped stable page", err)
	}
	if out, err := restarted.Get(f.ctx, apikey.GetRequest{Authentication: f.caller, KeyID: first.ID}); !errors.Is(err, apikey.ErrDenied) || out.Record.ID != "" {
		t.Fatal("OTP metadata reader fell back to the password bearer", err)
	}
	cookieSource, _ := metadataOTPSessionFixture(t, f, session.CredentialCookie)
	if out, err := restarted.Get(f.ctx, apikey.GetRequest{Authentication: cookieSource, KeyID: first.ID}); !errors.Is(err, apikey.ErrDenied) || out.Record.ID != "" {
		t.Fatal("OTP metadata reader reinterpreted browser cookie custody as a bearer", err)
	}
	if out, err := owner.Get(f.ctx, apikey.GetRequest{Authentication: caller, KeyID: first.ID}); !errors.Is(err, apikey.ErrDenied) || out.Record.ID != "" {
		t.Fatal("incumbent password service implicitly admitted an OTP bearer", err)
	}
	if out, err := reader.Get(f.ctx, apikey.GetRequest{Authentication: caller, OrganizationID: "unselected-organization", KeyID: first.ID}); !errors.Is(err, apikey.ErrDenied) || out.Record.ID != "" {
		t.Fatal("OTP self reader selected organization ownership", err)
	}
	if out, err := reader.Get(f.ctx, apikey.GetRequest{Authentication: caller, KeyID: foreign.ID}); !errors.Is(err, apikey.ErrDenied) || out.Record.ID != "" {
		t.Fatal("OTP self reader disclosed a different genuine owner's key metadata", err)
	}
	if out, err := reader.List(f.ctx, apikey.ListRequest{Authentication: caller, OrganizationID: "unselected-organization", Limit: 1}); !errors.Is(err, apikey.ErrDenied) || len(out.Records) != 0 {
		t.Fatal("OTP self page selected organization ownership", err)
	}
	if out, err := reader.List(f.ctx, apikey.ListRequest{Authentication: caller, Cursor: "invalid-position", Limit: 1}); !errors.Is(err, apikey.ErrInvalid) || len(out.Records) != 0 {
		t.Fatal("OTP reader bypassed the existing bounded cursor contract", err)
	}
	deniedConfig := metadataPolicy(t, f.config, metadataConsumerPolicy{base: &baselineEvaluator{}, deny: true})
	deniedOwner, err := apikeypg.NewService(f.pool, deniedConfig)
	if err != nil {
		t.Fatal(err)
	}
	denied, err := newOTPMetadataReader(deniedOwner, selected)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := denied.Get(f.ctx, apikey.GetRequest{Authentication: caller, KeyID: first.ID}); !errors.Is(err, apikey.ErrDenied) || out.Record.ID != "" {
		t.Fatal("OTP session possession replaced current metadata permission", err)
	}
	if out, err := denied.List(f.ctx, apikey.ListRequest{Authentication: caller, Cursor: page.NextCursor, Limit: 1}); !errors.Is(err, apikey.ErrDenied) || len(out.Records) != 0 {
		t.Fatal("OTP paging cursor replaced current metadata permission", err)
	}
	for _, method := range []string{"get", "list"} {
		t.Run("original deadline after "+method, func(t *testing.T) {
			now := time.Now().UTC()
			changed := config
			changed.Clock = &metadataOTPDisclosureClock{now: now}
			boundedSource := selected
			boundedSource.Validation.Clock = metadataOTPFixedClock{now: now}
			timedOwner, err := apikeypg.NewService(f.pool, changed)
			if err != nil {
				t.Fatal(err)
			}
			timed, err := newOTPMetadataReader(timedOwner, boundedSource)
			if err != nil {
				t.Fatal(err)
			}
			if method == "get" {
				if out, err := timed.Get(f.ctx, apikey.GetRequest{Authentication: caller, KeyID: first.ID}); !errors.Is(err, apikey.ErrDenied) || out.Record.ID != "" {
					t.Fatal("metadata lookup extended the original OTP deadline", err)
				}
			} else if out, err := timed.List(f.ctx, apikey.ListRequest{Authentication: caller, Limit: 1}); !errors.Is(err, apikey.ErrDenied) || len(out.Records) != 0 || out.NextCursor != "" {
				t.Fatal("metadata page extended the original OTP deadline", err)
			}
		})
	}
	canceled, cancel := context.WithCancel(f.ctx)
	cancel()
	if out, err := restarted.Get(canceled, apikey.GetRequest{Authentication: caller, KeyID: first.ID}); !errors.Is(err, context.Canceled) || out.Record.ID != "" {
		t.Fatal("canceled OTP metadata request disclosed data or lost cancellation", err)
	}
	for name, control := range map[string]struct{ deny, reset string }{
		"revoked source":              {`UPDATE session_store.sessions SET state='revoked' WHERE session_id='metadata-otp-session' AND tenant_id=$1 AND user_id=$2`, `UPDATE session_store.sessions SET state='active' WHERE session_id='metadata-otp-session' AND tenant_id=$1 AND user_id=$2`},
		"changed verified identifier": {`UPDATE identity.identifiers SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, `UPDATE identity.identifiers SET version=version-1 WHERE tenant_id=$1 AND user_id=$2`},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := f.pool.Raw().Exec(f.ctx, control.deny, baselineTenant, string(f.user)); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := f.pool.Raw().Exec(f.ctx, control.reset, baselineTenant, string(f.user)); err != nil {
					t.Error(err)
				}
			}()
			if out, err := restarted.Get(f.ctx, apikey.GetRequest{Authentication: caller, KeyID: first.ID}); !errors.Is(err, apikey.ErrDenied) || out.Record.ID != "" {
				t.Fatal("withdrawn original OTP authority disclosed metadata", err)
			}
			if out, err := restarted.List(f.ctx, apikey.ListRequest{Authentication: caller, Cursor: page.NextCursor, Limit: 1}); !errors.Is(err, apikey.ErrDenied) || len(out.Records) != 0 {
				t.Fatal("cursor bypassed withdrawn original OTP authority", err)
			}
		})
	}
	if after := metadataState(t, f); after != before {
		t.Fatal("OTP metadata Get/List changed key/configuration/command state")
	}
}

func newOTPMetadataReader(owner *apikeypg.Service, selected sessionpg.OTPSessionServiceConfig) (apikey.MetadataService, error) {
	return apikeypg.NewOTPMetadataService(owner, selected)
}

type metadataOTPFixedClock struct{ now time.Time }

func (c metadataOTPFixedClock) Now() time.Time { return c.now }

type metadataOTPDisclosureClock struct {
	now   time.Time
	calls int
}

func (c *metadataOTPDisclosureClock) Now() time.Time {
	c.calls++
	if c.calls > 1 {
		return c.now.Add(time.Hour)
	}
	return c.now
}

// Registration, email verification, password signin and API-key issuance use
// their genuine public owners. Only the complete stored OTP session projection
// is a fixture; this is not public OTP delivery or session-issuance proof.
func metadataOTPSessionFixture(t *testing.T, f nativeConsumerFixture, transport session.CredentialKind) (apikey.Authentication, sessionpg.OTPSessionServiceConfig) {
	t.Helper()
	token, err := session.ParseToken(f.caller.Bearer.Token())
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal(err)
	}
	password, err := f.config.Sessions.Get(f.ctx, session.GetRequest{TenantID: baselineTenant, Credential: credential})
	if err != nil || !password.Authenticated {
		t.Fatal("original genuine user session missing", err)
	}
	spec, err := password.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	domain, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	identifiers, err := domain.GetIdentifierState(f.ctx, identity.IdentifierQuery{TenantID: baselineTenant, UserID: f.user, MaximumIdentifiers: 128})
	if err != nil {
		t.Fatal(err)
	}
	if len(identifiers.Identifiers) != 1 || !identifiers.Identifiers[0].Verified {
		t.Fatal("genuine verified email missing")
	}
	identifier := identifiers.Identifiers[0]
	recipient, err := domain.ResolveRecipient(f.ctx, kernel.RecipientQuery{TenantID: baselineTenant, UserID: f.user, Kind: identifier.Kind, CanonicalValue: identifier.CanonicalValue, Eligibility: kernel.RecipientVerified})
	if err != nil || recipient.Suppressed {
		t.Fatal("genuine verified recipient missing", err)
	}
	spec.SessionID, spec.FamilyID = "metadata-otp-session", "metadata-otp-family"
	if transport == session.CredentialCookie {
		spec.SessionID, spec.FamilyID = "metadata-otp-cookie-session", "metadata-otp-cookie-family"
	}
	spec.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationOTP}
	now := time.Now().UTC().Truncate(time.Microsecond)
	spec.IssuedAt, spec.LastActivityAt = now.Add(-2*time.Minute), now
	vector, _ := spec.Authority.Bindings()
	keys, err := sessionpg.SessionAuthorityKeys(baselineTenant, f.user, spec.FamilyID, spec.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	vector.SessionFamily, vector.Session = session.AuthorityBinding{ScopeKey: keys.Family, Version: 1}, session.AuthorityBinding{ScopeKey: keys.Session, Version: 1}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	token, err = session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	lookup := f.config.LookupKeys[11]
	spec.Lookup, err = token.Digest(lookup, string(baselineTenant))
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := session.NewOTPAuthentication(session.OTPAuthenticationSpec{CommandID: commandID(t), SendCommandID: commandID(t), ChallengeID: string(commandID(t)), AttemptID: string(commandID(t)), IdentifierID: identifier.ID, IdentifierKind: identifier.Kind, IdentifierVersion: identifier.Version, VerificationVersion: recipient.Verification.Version, AuthenticatedAt: now.Add(-3 * time.Minute), ValidUntil: now.Add(-time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithOTP(spec, metadata)
	if err != nil {
		t.Fatal(err)
	}
	schema := uint32(3)
	var state *session.CSRFStateSpec
	if transport == session.CredentialCookie {
		csrfKey, _ := session.NewCSRFKey(1, []byte("01234567890123456789012345678901"))
		csrfToken, _ := session.NewCSRFToken()
		csrf, err := csrfToken.Digest(csrfKey, session.CSRFBinding{TenantID: baselineTenant, SessionID: spec.SessionID, SessionVersion: spec.Version})
		if err != nil {
			t.Fatal(err)
		}
		record, err = session.NewSessionWithOTPAndCSRF(spec, metadata, csrf)
		if err != nil {
			t.Fatal(err)
		}
		bindings, _ := csrf.Bindings()
		state, schema = &bindings, 4
	}
	remember, _ := spec.Remember.Bindings()
	otp, _ := metadata.Bindings()
	payload, err := json.Marshal(struct {
		Schema                   uint32
		SessionID, FamilyID      string
		TenantID                 identity.TenantID
		UserID                   identity.UserID
		Audience                 string
		Version, FamilyVersion   uint64
		Remember                 session.RememberPolicySpec
		Authority                session.AuthoritySnapshotSpec
		Lookup                   session.TokenDigest
		Authentication           session.AuthenticationMetadata
		IssuedAt, LastActivityAt time.Time
		OTP                      session.OTPAuthenticationSpec
		CSRF                     *session.CSRFStateSpec `json:",omitempty"`
	}{schema, spec.SessionID, spec.FamilyID, spec.TenantID, spec.UserID, spec.Audience, spec.Version, spec.FamilyVersion, remember, vector, spec.Lookup, spec.Authentication, spec.IssuedAt, spec.LastActivityAt, otp, state})
	if err != nil {
		t.Fatal(err)
	}
	lifetime, err := record.Lifetime(now)
	if err != nil {
		t.Fatal(err)
	}
	const layout = "2006-01-02T15:04:05.000000000Z"
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO session_store.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES($1,$2,$3,1,'active',$4)`, string(baselineTenant), spec.FamilyID, string(f.user), spec.IssuedAt.Format(layout)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO session_store.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,1,1,'active',$5,$6,$7,$8)`, string(baselineTenant), spec.SessionID, string(f.user), spec.FamilyID, int64(spec.Lookup.KeyVersion), spec.Lookup.Sum[:], lifetime.ExpiresAt.Format(layout), payload); err != nil {
		t.Fatal(err)
	}
	profile := sessionpg.OTPAdmissionConfig{GlobalAuthorityID: f.config.Profile.GlobalAuthorityID, PolicyNamespace: f.config.Profile.PolicyNamespace, Audience: f.config.Profile.Audience}
	selected := sessionpg.OTPSessionServiceConfig{Repository: f.config.Session, Profile: profile, Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: profile.Audience, Clock: f.config.Clock, MaximumDuration: 2 * time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookup}}}
	reader, err := sessionpg.NewOTPSessionService(f.pool, selected)
	if err != nil {
		t.Fatal(err)
	}
	credential, _ = session.NewCredential(transport, token)
	observed, err := reader.Get(f.ctx, session.GetRequest{TenantID: baselineTenant, Credential: credential})
	if err != nil || !observed.Authenticated {
		t.Fatal("stored original OTP session lacks real current native authority", err)
	}
	return apikey.Authentication{TenantID: baselineTenant, Bearer: authentication.NewBearerCredential(wire)}, selected
}
