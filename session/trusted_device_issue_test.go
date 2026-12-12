package session

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

type deviceIssueClock struct{ now time.Time }

func (c *deviceIssueClock) Now() time.Time { return c.now }

type deviceIssueExecutor struct {
	execute func(context.Context, IssueRequest) (IssueExecution, error)
}

func (e *deviceIssueExecutor) ExecuteIssue(ctx context.Context, r IssueRequest) (IssueExecution, error) {
	return e.execute(ctx, r)
}

func (*deviceIssueExecutor) RecoverIssue(context.Context, IssueRequest) (IssueExecution, error) {
	panic("trusted-device custody must not enter proof recovery")
}

func deviceIssueFixture(t *testing.T) (*SessionIssuer, SessionSpec, TrustedDeviceAuthentication, identity.CommandBinding, *deviceIssueClock, *deviceIssueExecutor) {
	t.Helper()
	spec, metadata := trustedDeviceSessionFixture(t)
	spec.Lookup = TokenDigest{}
	device, err := NewTrustedDeviceAuthentication(metadata)
	if err != nil {
		t.Fatal(err)
	}
	b := identity.CommandBinding{CommandID: metadata.CommandID, TenantID: spec.TenantID, AnonymousFlowID: "original-browser", ActorID: "ingress", ActorKind: authorization.SubjectServiceAccount, OperationID: "identity.mfa.trusted-device-use", PolicyID: "session-policy", PolicyVersion: 1, SchemaID: "mfa-trusted-device-use", SchemaVersion: 1, CorrelationID: "correlation"}
	clock := &deviceIssueClock{now: spec.IssuedAt}
	executor := &deviceIssueExecutor{}
	lookup, _ := NewDigestKey(1, make([]byte, 32))
	csrf, _ := NewCSRFKey(2, make([]byte, 32))
	cookie, _ := NewCookiePolicy(CookieConfig{Name: "__Host-session", SameSite: http.SameSiteStrictMode})
	issuer, err := NewTrustedDeviceSessionIssuerWithCSRF(executor, IssuerConfig{Clock: clock, MaximumDuration: time.Second, LookupKey: lookup, TokenSize: 32, Cookie: cookie}, csrf)
	if err != nil {
		t.Fatal(err)
	}
	return issuer, spec, device, b, clock, executor
}

func deviceIssueCommand(t *testing.T, binding identity.CommandBinding) identity.Command {
	t.Helper()
	cookie := bearer.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	command, err := identity.NewFeaturePreAuthCommand(identity.FeatureCommandSpec{Binding: binding, Operation: trustedDeviceUseOperation()}, cookie)
	if err != nil {
		t.Fatal(err)
	}
	return command
}

func TestTrustedDeviceIssuerDeliversOnlyExactNewCommit(t *testing.T) {
	for _, mode := range []string{"commit", "replay", "unknown", "error", "cancel", "expired", "changed-device", "changed-credential", "changed-csrf"} {
		t.Run(mode, func(t *testing.T) {
			issuer, spec, device, binding, clock, executor := deviceIssueFixture(t)
			prepared, err := issuer.PrepareTrustedDevice(binding, spec, device)
			if err != nil {
				t.Fatal("original device preparation failed", err)
			}
			projected, ok := prepared.Session()
			if !ok || projected.TrustedDeviceAuthentication() != device {
				t.Fatal("prepared structural session lost device provenance")
			}
			if _, ok := prepared.Request(); ok {
				t.Fatal("device custody advertised as proof recovery")
			}
			if _, err := prepared.CSRFToken(); err == nil {
				t.Fatal("synchronizer revealed before commitment")
			}
			if _, err := issuer.Issue(context.Background(), prepared); err == nil {
				t.Fatal("unbound device preparation executed")
			}
			command := deviceIssueCommand(t, binding)
			bound, err := issuer.BindTrustedDevice(prepared, command)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := issuer.BindTrustedDevice(prepared, command); !errors.Is(err, ErrIssuanceAlreadyBound) {
				t.Fatal("copied device preparation rebound", err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			executor.execute = func(_ context.Context, r IssueRequest) (IssueExecution, error) {
				got, record, ok := r.TrustedDeviceCommand()
				if !ok || got != command {
					t.Fatal("lost exact original command custody")
				}
				if _, ok := r.Command(); ok {
					t.Fatal("device intent became proof admission")
				}
				if _, ok := r.AuthenticatedProof(); ok {
					t.Fatal("device intent became authenticated proof")
				}
				if err := r.Validate(nil, clock.now); !errors.Is(err, ErrInvalidIssueRequest) {
					t.Fatal("device request entered proof validation", err)
				}
				stored, _ := record.Bindings()
				if stored.Authentication != spec.Authentication || stored.Remember != spec.Remember || record.MFAAuthentication() != (MFAAuthentication{}) || record.TrustedDeviceAuthentication() != device {
					t.Fatal("device issuance changed original assurance, remember or provenance")
				}
				result := IssueExecution{Receipt: identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit", Feature: &identity.FeatureReceipt{Operation: trustedDeviceUseOperation()}}, Session: record}
				switch mode {
				case "replay":
					result.Replayed = true
				case "unknown":
					result.Receipt.Outcome, result.Session = identity.CommitOutcomeUnknown, Session{}
				case "error":
					return result, errors.New("private dependency detail")
				case "cancel":
					cancel()
				case "expired":
					metadata, _ := device.Bindings()
					clock.now = metadata.ValidUntil
				case "changed-device":
					metadata, _ := device.Bindings()
					metadata.DeviceVersion++
					changed, _ := NewTrustedDeviceAuthentication(metadata)
					result.Session, _ = NewSessionWithTrustedDeviceAndCSRF(stored, changed, record.CSRFState())
				case "changed-credential":
					stored.Authentication.CredentialVersion++
					result.Session, _ = NewSessionWithTrustedDeviceAndCSRF(stored, device, record.CSRFState())
				case "changed-csrf":
					csrf, _ := record.CSRFState().Bindings()
					csrf.Digest[0]++
					changed, _ := NewCSRFState(csrf)
					result.Session, _ = NewSessionWithTrustedDeviceAndCSRF(stored, device, changed)
				}
				return result, nil
			}
			result, err := issuer.Issue(ctx, bound)
			if mode == "commit" {
				if err != nil || result.Token == (Token{}) || result.Cookie.Name != "__Host-session" {
					t.Fatal("exact new commit did not deliver original custody", err)
				}
				metadata, _ := device.Bindings()
				if !result.DeliveryValidUntil.Equal(metadata.ValidUntil) {
					t.Fatal("device completion renewed original exclusive delivery bound")
				}
				csrf, err := bound.CSRFToken()
				if err != nil {
					t.Fatal(err)
				}
				if _, err = csrf.Reveal(); err != nil {
					t.Fatal(err)
				}
				if _, err = csrf.Reveal(); !errors.Is(err, ErrTokenAlreadyRevealed) {
					t.Fatal("synchronizer revealed twice", err)
				}
				if _, err = result.Token.Reveal(); err != nil {
					t.Fatal(err)
				}
				if _, err = result.Token.Reveal(); !errors.Is(err, ErrTokenAlreadyRevealed) {
					t.Fatal("bearer revealed twice", err)
				}
			} else {
				if result.Token != (Token{}) || result.Cookie.Name != "" {
					t.Fatal("non-deliverable outcome disclosed a credential")
				}
				if _, err := bound.CSRFToken(); err == nil {
					t.Fatal("non-deliverable outcome disclosed synchronizer")
				}
				if mode != "replay" && err == nil {
					t.Fatal("invalid outcome accepted")
				}
			}
			if _, err := issuer.Recover(context.Background(), bound.state.request); !errors.Is(err, ErrInvalidIssuance) {
				t.Fatal("secret-bearing device request entered recovery", err)
			}
		})
	}
}

func TestTrustedDeviceIssuerRejectsWrongProfileScopeAndCustody(t *testing.T) {
	for _, change := range []string{"lookup", "version", "activity", "command", "tenant", "user", "ordinary-proof", "assurance", "remember", "expired"} {
		t.Run(change, func(t *testing.T) {
			issuer, spec, device, binding, clock, _ := deviceIssueFixture(t)
			switch change {
			case "lookup":
				spec.Lookup = TokenDigest{KeyVersion: 1, Sum: [32]byte{1}}
			case "version":
				spec.Version++
			case "activity":
				spec.LastActivityAt = spec.LastActivityAt.Add(time.Second)
			case "command":
				binding.CommandID = "CQkJCQkJCQkJCQkJCQkJCQ"
			case "tenant":
				binding.TenantID = "other"
			case "user":
				binding.UserID = spec.UserID
			case "ordinary-proof":
				spec.Authentication.Proof.Purpose = "session-issue"
			case "assurance":
				spec.Authentication.Proof.Assurance = auth.AssuranceMultiFactor
			case "remember":
				spec.Remember, _ = NewRememberPolicy(RememberPolicySpec{Choice: PersistentSession, AbsoluteTTL: time.Hour, IdleTTL: time.Hour, RefreshAfter: 30 * time.Minute, FreshFor: 15 * time.Minute})
			case "expired":
				metadata, _ := device.Bindings()
				clock.now = metadata.ValidUntil
			}
			if _, err := issuer.PrepareTrustedDevice(binding, spec, device); err == nil {
				t.Fatal("invalid original device scope accepted")
			}
		})
	}
	issuer, spec, device, binding, _, _ := deviceIssueFixture(t)
	prepared, err := issuer.PrepareTrustedDevice(binding, spec, device)
	if err != nil {
		t.Fatal(err)
	}
	feature := identity.FeatureCommandSpec{Binding: binding, Operation: trustedDeviceUseOperation()}
	plain, _ := identity.NewFeatureCommand(feature)
	code, _ := auth.NewOneTimeCode("123456")
	cookie := bearer.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	withCode, _ := identity.NewFeatureOneTimeCodePreAuthCommand(feature, code, cookie)
	withSession, _ := identity.NewFeatureSessionCommand(feature, cookie)
	for _, command := range []identity.Command{{}, plain, withCode, withSession} {
		if _, err := issuer.BindTrustedDevice(prepared, command); !errors.Is(err, ErrInvalidIssuance) {
			t.Fatal("missing or foreign credential custody accepted", err)
		}
	}
	bound, err := issuer.BindTrustedDevice(prepared, deviceIssueCommand(t, binding))
	if err != nil {
		t.Fatal("invalid attempts consumed bind claim", err)
	}
	other, _, _, _, _, _ := deviceIssueFixture(t)
	if _, err := other.BindTrustedDevice(prepared, deviceIssueCommand(t, binding)); !errors.Is(err, ErrInvalidIssuance) {
		t.Fatal("foreign issuer accepted preparation", err)
	}
	password, _ := NewPasswordSessionIssuer(issuer.executor, issuer.config)
	if _, err := password.PrepareTrustedDevice(binding, spec, device); !errors.Is(err, ErrInvalidIssuance) {
		t.Fatal("password profile accepted device preparation", err)
	}
	if _, err := issuer.PreparePassword(binding, spec); !errors.Is(err, ErrInvalidIssuance) {
		t.Fatal("device profile accepted password preparation", err)
	}
	if _, _, ok := (IssueRequest{}).TrustedDeviceCommand(); ok {
		t.Fatal("zero request supplied device command")
	}
	if _, ok := bound.Request(); ok {
		t.Fatal("bound device exposed proof recovery")
	}
}

func TestTrustedDeviceIssuerCopiedCustodyExecutesOnce(t *testing.T) {
	issuer, spec, device, binding, _, executor := deviceIssueFixture(t)
	prepared, err := issuer.PrepareTrustedDevice(binding, spec, device)
	if err != nil {
		t.Fatal(err)
	}
	command := deviceIssueCommand(t, binding)
	var bindWins atomic.Int32
	var bound PreparedIssuance
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			candidate, err := issuer.BindTrustedDevice(prepared, command)
			if err == nil {
				bindWins.Add(1)
				bound = candidate
			} else if !errors.Is(err, ErrIssuanceAlreadyBound) {
				t.Error("copied bind failed unexpectedly", err)
			}
		})
	}
	group.Wait()
	if bindWins.Load() != 1 {
		t.Fatal("copied preparation bound more than once")
	}
	var executions, deliveries atomic.Int32
	executor.execute = func(_ context.Context, r IssueRequest) (IssueExecution, error) {
		executions.Add(1)
		_, record, _ := r.TrustedDeviceCommand()
		return IssueExecution{Receipt: identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit", Feature: &identity.FeatureReceipt{Operation: trustedDeviceUseOperation()}}, Session: record}, nil
	}
	for range 8 {
		group.Go(func() {
			result, err := issuer.Issue(context.Background(), bound)
			if err == nil && result.Token != (Token{}) {
				deliveries.Add(1)
			} else if !errors.Is(err, ErrIssuanceAlreadyAttempted) {
				t.Error("copied issue failed unexpectedly", err)
			}
		})
	}
	group.Wait()
	if executions.Load() != 1 || deliveries.Load() != 1 {
		t.Fatal("copied custody duplicated execution or token delivery")
	}
}

func TestTrustedDeviceIssuerRejectsInvalidComposition(t *testing.T) {
	issuer, _, _, _, _, _ := deviceIssueFixture(t)
	for _, change := range []string{"authority", "csrf", "executor", "clock", "cookie", "lookup", "duration", "token-size"} {
		t.Run(change, func(t *testing.T) {
			config, executor, csrf := issuer.config, issuer.executor, issuer.csrfKey
			switch change {
			case "authority":
				config.Authority = &auth.AuthorityAuthenticator{}
			case "csrf":
				csrf = CSRFKey{}
			case "executor":
				executor = (*deviceIssueExecutor)(nil)
			case "clock":
				config.Clock = (*deviceIssueClock)(nil)
			case "cookie":
				config.Cookie = CookiePolicy{}
			case "lookup":
				config.LookupKey = DigestKey{}
			case "duration":
				config.MaximumDuration = 31 * time.Second
			case "token-size":
				config.TokenSize = 31
			}
			if got, err := NewTrustedDeviceSessionIssuerWithCSRF(executor, config, csrf); got != nil || !errors.Is(err, ErrInvalidIssuer) {
				t.Fatal("invalid trusted composition accepted", err)
			}
		})
	}
}
