package apikeyvalkey

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// This narrow verifier observes dispatch only. Denial avoids projection IO;
// these tests make no Valkey interoperability or primary-authority claim.
type admissionSource struct {
	mu            sync.Mutex
	attempts      []apikey.VerificationAttemptID
	afterDispatch func(context.Context)
}

func (s *admissionSource) VerifyAndConsume(ctx context.Context, r apikey.AtomicVerificationRequest) (apikey.AtomicVerificationResult, error) {
	s.mu.Lock()
	s.attempts = append(s.attempts, r.AttemptID)
	s.mu.Unlock()
	if s.afterDispatch != nil {
		s.afterDispatch(ctx)
	}
	return apikey.AtomicVerificationResult{AttemptID: r.AttemptID, State: apikey.VerificationAttemptNotDebited, Outcome: identity.CommitOutcomeNotCommitted}, apikey.ErrDenied
}

func (*admissionSource) ReconcileVerifyAndConsume(context.Context, apikey.VerificationReconcileQuery) (apikey.AtomicVerificationResult, error) {
	return apikey.AtomicVerificationResult{}, apikey.ErrInvalid
}
func (*admissionSource) ApplyPermissionReduction(context.Context, apikey.PermissionReductionDecision) (apikey.PermissionReductionResult, error) {
	return apikey.PermissionReductionResult{}, apikey.ErrInvalid
}
func (*admissionSource) ReconcilePermissionReduction(context.Context, apikey.PermissionReductionReconcileQuery) (apikey.PermissionReductionResult, error) {
	return apikey.PermissionReductionResult{}, apikey.ErrInvalid
}
func (*admissionSource) ObserveSourceAuthority(context.Context, apikey.SourceAuthorityBinding) (apikey.SourceAuthorityObservation, error) {
	return apikey.SourceAuthorityObservation{}, apikey.ErrDenied
}
func (*admissionSource) Now() time.Time { return time.Now().UTC() }

func admissionFixture(t *testing.T) (*Cache, *admissionSource, apikey.AtomicVerificationRequest) {
	t.Helper()
	configuration, err := apikey.NewConfiguration(apikey.ConfigurationSpec{
		ID: "automation", Revision: 1, State: apikey.ConfigurationActive,
		Issuer: "https://issuer.example", Environment: "test", Audience: "resource-api",
		PermissionReduction: apikey.PermissionReductionNarrow,
		MaximumLifetime:     90 * 24 * time.Hour, MaximumRead: time.Second,
		ClockUncertainty: time.Second, DecisionRaceBudget: time.Second,
		Quota: apikey.QuotaUnlimited, Cache: apikey.CacheDisabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	var wrapping [32]byte
	if _, err := rand.Read(wrapping[:]); err != nil {
		t.Fatal(err)
	}
	keys, err := keyring.New(map[string][]byte{"projection-v1": wrapping[:]})
	clear(wrapping[:])
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	source := &admissionSource{}
	projection := apikey.PositiveProjectionConfig{Configuration: configuration, TenantID: "tenant-a", Store: source, Verifier: source, Authority: source, Crypto: crypto, Clock: source, Namespace: "admission", DeploymentEpoch: 1, KeyReference: "projection-v1", MaximumDuration: time.Second, MaximumBytes: 65536}
	codec, err := apikey.NewPositiveProjectionCodec(projection)
	if err != nil {
		t.Fatal(err)
	}
	lifetime, stop := context.WithCancel(context.Background())
	// Bypass only the constructor's TLS service probe, not the actual codec or
	// VerifyAndConsume call. The selected denial path performs no cache IO.
	cache := &Cache{state: &cacheState{config: Config{MaximumDuration: time.Second}, projection: projection, codec: codec, sem: make(chan struct{}, 1), lifetime: lifetime, stop: stop}}
	t.Cleanup(cache.Close)
	secret, err := apikey.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	request := apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(id), TenantID: projection.TenantID, ConfigurationID: "automation", ConfigurationRevision: 1, Secret: secret, RequiredPermissions: []string{"invoice.read"}}
	if err := request.Validate(configuration); err != nil {
		t.Fatal(err)
	}
	return cache, source, request
}

func assertAdmissionRejected(t *testing.T, out apikey.AtomicVerificationResult, err error) {
	t.Helper()
	if !errors.Is(err, ErrUnavailable) || out.Result != nil || out != (apikey.AtomicVerificationResult{}) {
		t.Errorf("pre-admission cancellation dispatched a verification or returned a receipt: unavailable=%t, principal=%t, receipt=%t", errors.Is(err, ErrUnavailable), out.Result != nil, out != (apikey.AtomicVerificationResult{}))
	}
}

func assertLiveAdmission(t *testing.T, cache *Cache, source *admissionSource, request apikey.AtomicVerificationRequest) {
	t.Helper()
	source.mu.Lock()
	before := len(source.attempts)
	source.mu.Unlock()
	out, err := cache.VerifyAndConsume(t.Context(), request)
	if !errors.Is(err, apikey.ErrDenied) || out.AttemptID != request.AttemptID || out.State != apikey.VerificationAttemptNotDebited || out.Outcome != identity.CommitOutcomeNotCommitted || out.Result != nil {
		t.Fatal("live admission did not preserve the source's original denial and supplied attempt")
	}
	source.mu.Lock()
	defer source.mu.Unlock()
	if len(source.attempts) != before+1 || source.attempts[before] != request.AttemptID {
		t.Fatal("live admission did not invoke the verifier exactly once with the supplied attempt")
	}
}

func TestVerifyAndConsumeRejectsCanceledBeforeAdmission(t *testing.T) {
	for _, expired := range []bool{false, true} {
		name := "canceled"
		if expired {
			name = "expired"
		}
		t.Run(name, func(t *testing.T) {
			cache, source, request := admissionFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			if expired {
				cancel()
				ctx, cancel = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
			}
			cancel()
			// With the defect, each free slot and Done are both ready. Repetition
			// makes the select's random choice a robust regression, not a sleep.
			for range 64 {
				out, err := cache.VerifyAndConsume(ctx, request)
				assertAdmissionRejected(t, out, err)
			}
			source.mu.Lock()
			calls := len(source.attempts)
			source.mu.Unlock()
			if calls != 0 {
				t.Errorf("canceled calls reached verifier %d times", calls)
			}
			assertLiveAdmission(t, cache, source, request)
		})
	}
}

// observingAdmissionContext signals context derivation after begin has
// registered the operation, while the sole admission slot is still occupied.
type observingAdmissionContext struct {
	context.Context
	once    sync.Once
	derived chan struct{}
}

func (c *observingAdmissionContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.derived) })
	return c.Context.Done()
}

func TestVerifyAndConsumeRejectsCanceledWaitingAdmission(t *testing.T) {
	cache, source, request := admissionFixture(t)
	for range 64 {
		_, release, err := cache.begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		observed := &observingAdmissionContext{Context: ctx, derived: make(chan struct{})}
		type answer struct {
			out apikey.AtomicVerificationResult
			err error
		}
		finished := make(chan answer, 1)
		go func() { out, err := cache.VerifyAndConsume(observed, request); finished <- answer{out, err} }()
		select {
		case <-observed.derived:
		case <-time.After(5 * time.Second):
			cancel()
			release()
			t.Fatal("waiting caller did not reach admission")
		}
		cancel()
		release()
		select {
		case result := <-finished:
			assertAdmissionRejected(t, result.out, result.err)
		case <-time.After(5 * time.Second):
			t.Fatal("canceled waiting caller did not finish")
		}
	}
	source.mu.Lock()
	calls := len(source.attempts)
	source.mu.Unlock()
	if calls != 0 {
		t.Errorf("canceled waiting calls reached verifier %d times", calls)
	}
	assertLiveAdmission(t, cache, source, request)
}

func TestVerifyAndConsumeCloseRejectsWaitingAdmission(t *testing.T) {
	for range 32 {
		cache, source, request := admissionFixture(t)
		_, release, err := cache.begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		observed := &observingAdmissionContext{Context: t.Context(), derived: make(chan struct{})}
		type answer struct {
			out apikey.AtomicVerificationResult
			err error
		}
		finished := make(chan answer, 1)
		go func() { out, err := cache.VerifyAndConsume(observed, request); finished <- answer{out, err} }()
		select {
		case <-observed.derived:
		case <-time.After(5 * time.Second):
			release()
			t.Fatal("waiting caller did not reach admission")
		}
		closed := make(chan struct{})
		go func() { cache.Close(); close(closed) }()
		<-cache.state.lifetime.Done()
		release()
		select {
		case result := <-finished:
			assertAdmissionRejected(t, result.out, result.err)
		case <-time.After(5 * time.Second):
			t.Fatal("Close did not release waiting caller")
		}
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatal("Close did not finish after releasing admission")
		}
		source.mu.Lock()
		calls := len(source.attempts)
		source.mu.Unlock()
		if calls != 0 {
			t.Errorf("Close allowed waiting verification to dispatch %d times", calls)
		}
	}
}

func TestVerifyAndConsumePreservesDispatchedOutcomeAfterCancellation(t *testing.T) {
	cache, source, request := admissionFixture(t)
	entered := make(chan struct{})
	source.afterDispatch = func(ctx context.Context) { close(entered); <-ctx.Done() }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	type answer struct {
		out apikey.AtomicVerificationResult
		err error
	}
	finished := make(chan answer, 1)
	go func() { out, err := cache.VerifyAndConsume(ctx, request); finished <- answer{out, err} }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("live source did not receive admitted attempt")
	}
	cancel()
	select {
	case result := <-finished:
		if !errors.Is(result.err, apikey.ErrDenied) || result.out.AttemptID != request.AttemptID || result.out.State != apikey.VerificationAttemptNotDebited || result.out.Outcome != identity.CommitOutcomeNotCommitted {
			t.Fatal("cancellation relabeled the already-dispatched original outcome")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("dispatched cancellation did not finish")
	}
	source.afterDispatch = nil
	assertLiveAdmission(t, cache, source, request)
}
