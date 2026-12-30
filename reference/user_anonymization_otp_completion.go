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
	completion  *otppg.AnonymizedOTPCompletion
	application *kernel.UserAnonymizeOTPApplication
	schema      string
	selection   kernel.UserAnonymizeConsumerSelection
	routes      map[otppg.UserAnonymizeOTPConsumerRoute]otppg.UserAnonymizeOTPConsumerRecoverer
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
	// Every composed OTP consuming owner registered itself as it entered the
	// graph; one without a recoverer refuses the consumer, so a new owner
	// fails closed until it gains one.
	var recoverers []otppg.UserAnonymizeOTPConsumerRecoverer
	for _, owner := range f.otpConsumers {
		if owner.recoverer == nil {
			return nil, identity.InvalidInputError{Field: "reference_user_anonymization_otp_recoverer_" + owner.name}
		}
		recoverers = append(recoverers, owner.recoverer)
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
	// The owner application borrows the same native completion as its
	// trusted source, under the same contract and retention.
	application, err := kernel.NewUserAnonymizeOTPApplication(d.PostgreSQL, kernel.UserAnonymizeOTPApplicationConfig{
		ConsumerContract: contract, RetentionPolicyVersion: n.RetentionPolicyVersion, MaximumDuration: min(c.OTP.Timeout, 5*time.Second), Completion: completion,
	})
	if err != nil {
		return nil, err
	}
	return &userAnonymizationOTPState{completion: completion, application: application, schema: c.OTP.Store.Schema, routes: routes,
		selection: kernel.UserAnonymizeConsumerSelection{ID: "identity/otp", Contract: contract, RetentionPolicyVersion: n.RetentionPolicyVersion}}, nil
}

// Routes key each recoverer's operations on the identity a pending consumer
// is routed by: what its reserved challenge retains plus the schema its
// journal claim retains. One operation named twice can't be told apart, so
// composition refuses it.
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

type otpConsumerRegistration struct {
	name      string
	recoverer otppg.UserAnonymizeOTPConsumerRecoverer
}

// registerOTPConsumer records a composed OTP consuming owner and its
// anonymization recoverer, nil when it has none.
func (f *featureState) registerOTPConsumer(name string, composed bool, recoverer otppg.UserAnonymizeOTPConsumerRecoverer) {
	if composed {
		f.otpConsumers = append(f.otpConsumers, otpConsumerRegistration{name: name, recoverer: recoverer})
	}
}

// UserAnonymizationOTPDeliveryOriginsMigrationNamespace owns the native OTP
// delivery origins, composed with the OTP anonymization completion.
const UserAnonymizationOTPDeliveryOriginsMigrationNamespace = "identity_otp_delivery_origins"

// migration is the erasure history: the erasure and its validation, then
// the origin erasure, which needs the delivery origins installed first.
func (n *userAnonymizationOTPState) migration(ctx context.Context) ([]migrations.Migration, error) {
	steps, err := (otppg.UserAnonymizeErasureMigrationSource{Schema: n.schema, Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	// Installed databases hold the origin erasure at version 3. A change to
	// the erasure's step count must not silently renumber it.
	if len(steps) != 2 {
		return nil, identity.UnavailableError{}
	}
	origin, err := (otppg.UserAnonymizeOriginErasureMigrationSource{Schema: n.schema, Version: 3}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(steps, origin...), nil
}

// originsMigration records each native send's recipient, so the erasure
// reaches the subject-less challenges of anonymous sign-in. It installs
// before the erasure history. Versions 2 to 4 widen the projection to the
// pre-auth MFA login send, so its email is bound to the user as well.
func (n *userAnonymizationOTPState) originsMigration(ctx context.Context) ([]migrations.Migration, error) {
	origins, err := (otppg.UserAnonymizeDeliveryOriginsMigrationSource{Schema: n.schema, Version: 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	login, err := (otppg.UserAnonymizeDeliveryOriginsMFALoginMigrationSource{Schema: n.schema, Version: 2, ValidationVersion: 3, SwapVersion: 4}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(origins, login...), nil
}

func otpDeliveryOriginsStorageGuard(schema string) migrationGuard {
	return migrationGuard{version: 1, schema: schema, tables: []string{"user_anonymize_delivery_origins"}, functions: []string{"guard_delivery_origin"},
		triggers: []migrationTrigger{
			{table: "user_anonymize_delivery_origins", name: "otp_delivery_origin_immutable", function: "guard_delivery_origin", before: true, row: true, update: true, del: true},
			{table: "user_anonymize_delivery_origins", name: "otp_delivery_origin_no_truncate", function: "guard_delivery_origin", before: true, truncate: true},
		}}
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
	return &UserAnonymizationOTPCompletionWorker{service: UserAnonymizationService(f)}, nil
}

// Complete erases the anonymized user's OTP custody and records the
// identity/otp acknowledgement. While a consuming command is still pending on
// one of the user's challenges, it first settles each through the recoverer
// owning its operation (a live lease stays pending), then retries once.
// Remaining means a lease is still live; call again after it ends (at most
// one minute). An operation without a recoverer is a definite error, and a
// pending consumer whose journal claim can't be routed returns
// otppg.UserAnonymizeOTPConsumerClaimError naming it: report it, it does not
// clear on retry. Use a scope from trusted dispatch, not from an HTTP request.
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

// ApplyToOwner records the original signed identity/otp acknowledgement for
// this exact scope in the identity owner's applications. Before any
// acknowledgement it reports the retryable postgres.ErrUserAnonymizeCompletionPending
// class; run Complete and retry. It does not finalize the account.
func (w *UserAnonymizationOTPCompletionWorker) ApplyToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeOTP, error) {
	n, ctx, done, err := w.enterApplication(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeOTP{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(n.application.Apply(ctx, scope))
}

// ApplicationStatus reads the retained owner record without reapplying it.
func (w *UserAnonymizationOTPCompletionWorker) ApplicationStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeOTP, error) {
	n, ctx, done, err := w.enterApplication(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeOTP{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(n.application.Status(ctx, scope))
}

func (w *UserAnonymizationOTPCompletionWorker) enterApplication(ctx context.Context, tenant identity.TenantID) (*userAnonymizationOTPState, context.Context, func(), error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, _, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	n := w.otpState()
	if n == nil || n.application == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return n, call, done, nil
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
	//glippy:ignore context/no-background -- release the pending-consumer read transaction even after caller cancellation.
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
		//glippy:ignore context/no-background -- release the recovery transaction even after caller cancellation.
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
