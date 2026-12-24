package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// UserAnonymizationOTPCompletionConfig selects the identity/otp anonymization
// consumer and its independent evidence keys. Keep earlier versions while
// their acknowledgements are readable. The worker copies the key map.
type UserAnonymizationOTPCompletionConfig struct {
	CurrentKeyVersion uint32
	RetainedKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// userAnonymizationOTPState is the composed identity/otp consumer: the
// erasure completion plus one recoverer per composed OTP consuming operation.
type userAnonymizationOTPState struct {
	completion *otppg.AnonymizedOTPCompletion
	schema     string
	selection  kernel.UserAnonymizeConsumerSelection
	routes     map[otppg.UserAnonymizeOTPConsumerRoute]otppg.UserAnonymizeOTPConsumerRecoverer
}

// composeUserAnonymizationOTP selects the identity/otp consumer only when every
// composed OTP consuming owner has a recoverer, so a pending consuming command
// can always be settled before its custody is erased. Any composed owner
// without one refuses startup and names it.
func composeUserAnonymizationOTP(c StoreConfiguration, d ReferenceDependencies, f *featureState) (*userAnonymizationOTPState, error) {
	if c.UserAnonymization == nil || c.UserAnonymization.OTPCompletion == nil {
		return nil, nil
	}
	n := c.UserAnonymization
	selected := n.OTPCompletion
	contract, ok := n.ConsumerContracts["identity/otp"]
	if c.OTP == nil || f == nil || !ok || d.PostgreSQL == nil {
		return nil, identity.InvalidInputError{Field: "reference_user_anonymization_otp"}
	}
	// Every composed OTP consuming owner must be recoverable. These have no
	// recoverer yet; phone enrollment confirmation also shares its operation
	// with phone signup verification, and the MFA OTP enrollment owner covers
	// enrollment confirmation, the active step-up and factor replacement.
	for owner, composed := range map[string]bool{
		"phone":              f.phone != nil,
		"mfaOTPEnrollment":   f.mfaOTPEnrollment != nil,
		"email.otpChange":    f.email != nil && f.email.otpChange != nil,
		"passwordOTP":        f.passwordOTP != nil,
		"firstPassword":      f.firstPassword != nil,
		"oauthFirstPassword": f.oauthFirstPassword != nil,
		"phoneChange":        f.phoneChange != nil,
		"emailOTPReset":      f.emailOTPReset != nil,
		"phonePasswordReset": f.phonePasswordReset != nil,
	} {
		if composed {
			return nil, identity.InvalidInputError{Field: "reference_user_anonymization_otp_recoverer_" + owner}
		}
	}
	var recoverers []otppg.UserAnonymizeOTPConsumerRecoverer
	if f.signin != nil {
		recoverers = append(recoverers, f.signin)
	}
	if f.phoneOTPSignin != nil && f.phoneOTPSignin.owner != nil {
		recoverers = append(recoverers, f.phoneOTPSignin.owner)
	}
	if f.phoneSignup != nil && f.phoneSignup.verify != nil {
		recoverers = append(recoverers, f.phoneSignup.verify)
	}
	if f.email != nil && f.email.otpVerification != nil {
		recoverers = append(recoverers, f.email.otpVerification)
	}
	routes, err := userAnonymizationOTPRoutes(recoverers)
	if err != nil {
		return nil, err
	}
	completion, err := otppg.NewAnonymizedOTPCompletion(d.PostgreSQL, otppg.OTPAnonymizationCompletionConfiguration{
		Schema: c.OTP.Store.Schema, MaximumDuration: min(c.OTP.Timeout, 5*time.Second), LockoutKey: c.OTP.Store.LockoutKey,
		ConsumerContract: contract, RetentionPolicyVersion: n.RetentionPolicyVersion,
		CurrentKeyVersion: selected.CurrentKeyVersion, RetainedKeys: selected.RetainedKeys,
	})
	if err != nil {
		return nil, err
	}
	return &userAnonymizationOTPState{completion: completion, schema: c.OTP.Store.Schema, routes: routes,
		selection: kernel.UserAnonymizeConsumerSelection{ID: "identity/otp", Contract: contract, RetentionPolicyVersion: n.RetentionPolicyVersion}}, nil
}

// Routes key each recoverer's operations on the identity a reserved challenge
// retains. Two operations with one route, even under different schemas, can't
// be told apart from storage, so composition refuses them.
func userAnonymizationOTPRoutes(recoverers []otppg.UserAnonymizeOTPConsumerRecoverer) (map[otppg.UserAnonymizeOTPConsumerRoute]otppg.UserAnonymizeOTPConsumerRecoverer, error) {
	routes := make(map[otppg.UserAnonymizeOTPConsumerRoute]otppg.UserAnonymizeOTPConsumerRecoverer)
	for _, r := range recoverers {
		operations := r.UserAnonymizeOTPConsumerOperations()
		if len(operations) == 0 {
			return nil, identity.InvalidInputError{Field: "reference_user_anonymization_otp_recoverer"}
		}
		for _, operation := range operations {
			route := otppg.UserAnonymizeOTPConsumerRouteOf(operation)
			if _, duplicate := routes[route]; duplicate {
				return nil, identity.InvalidInputError{Field: "reference_user_anonymization_otp_route_collision"}
			}
			routes[route] = r
		}
	}
	return routes, nil
}

func (n *userAnonymizationOTPState) migration(ctx context.Context) ([]migrations.Migration, error) {
	return (otppg.UserAnonymizeErasureMigrationSource{Schema: n.schema, Version: 1}).Load(ctx)
}

func otpCompletionStorageGuards(schema string) []migrationGuard {
	return []migrationGuard{
		{version: 1, schema: schema, tables: []string{"user_anonymize_erasures", "user_anonymize_lockout_deletions", "user_anonymize_acknowledgements"},
			columns: []string{"challenges.anonymized_at"}, functions: []string{"guard_user_anonymize_erasure", "keep_user_anonymize_acknowledgement"}},
	}
}

// UserAnonymizationOTPCompletionWorker borrows the initialized primary graph
// for trusted anonymization dispatch. It starts no jobs.
type UserAnonymizationOTPCompletionWorker struct{ service UserAnonymizationService }

// UserAnonymizationOTPCompletion returns the explicitly selected worker.
func (f FeatureSet) UserAnonymizationOTPCompletion() (*UserAnonymizationOTPCompletionWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed || f.state.features.userAnonymizationOTP == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationOTPCompletionWorker{service: UserAnonymizationService{state: f.state}}, nil
}

// Complete erases the anonymized user's OTP custody and records the
// identity/otp acknowledgement. While a consuming command is still pending on
// one of the user's challenges, it first settles each through the recoverer
// owning its operation (a live lease stays pending), then retries once.
// Remaining means a lease is still live; call again after it ends (at most
// one minute). An operation without a recoverer is a definite error. Use a
// scope from trusted dispatch, not from an HTTP request.
func (w *UserAnonymizationOTPCompletionWorker) Complete(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (otppg.OTPAnonymizationCompletionResult, error) {
	var zero otppg.OTPAnonymizationCompletionResult
	if w == nil {
		return zero, identity.UnavailableError{}
	}
	ctx, done, _, err := w.service.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	n := w.otpState()
	if n == nil {
		return zero, identity.UnavailableError{}
	}
	if err := otppg.VerifyUserAnonymizeErasureSchema(ctx, w.service.state.pool.Raw(), n.schema); err != nil {
		return zero, err
	}
	out, err := n.completion.Complete(ctx, scope)
	if err != nil || out.State != otppg.OTPAnonymizationRemaining {
		return out, err
	}
	if err := w.settle(ctx, n, scope); err != nil {
		return zero, err
	}
	return n.completion.Complete(ctx, scope)
}

func (w *UserAnonymizationOTPCompletionWorker) otpState() *userAnonymizationOTPState {
	s := w.service.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.features == nil {
		return nil
	}
	return s.features.userAnonymizationOTP
}

// settle recovers each pending consuming command of the scope in its own
// transaction; a live lease leaves that command pending.
func (w *UserAnonymizationOTPCompletionWorker) settle(ctx context.Context, n *userAnonymizationOTPState, scope kernel.UserAnonymizeCascadeScope) error {
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := w.service.state.pool.Raw().Begin(call)
	if err != nil {
		return identity.UnavailableError{}
	}
	pending, err := n.completion.ReadUserAnonymizePendingConsumers(call, tx, scope, 16)
	release, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	_ = tx.Rollback(release)
	stop()
	if err != nil {
		return err
	}
	for _, consumer := range pending {
		r, ok := n.routes[consumer.Route]
		if !ok {
			return identity.InvalidInputError{Field: "reference_user_anonymization_otp_route_" + consumer.Route.OperationID}
		}
		if err := w.recoverOne(ctx, n, r, scope, consumer.CommandID); err != nil {
			return err
		}
	}
	return nil
}

func (w *UserAnonymizationOTPCompletionWorker) recoverOne(ctx context.Context, n *userAnonymizationOTPState, r otppg.UserAnonymizeOTPConsumerRecoverer, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID) error {
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := w.service.state.pool.Raw().Begin(call)
	if err != nil {
		return identity.UnavailableError{}
	}
	defer func() {
		release, stop := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer stop()
		_ = tx.Rollback(release)
	}()
	if _, err := r.RecoverUserAnonymizeOTPConsumer(call, tx, scope, original, n.selection, n.completion); err != nil {
		return err
	}
	if err := tx.Commit(call); err != nil {
		return identity.UnavailableError{}
	}
	return nil
}
