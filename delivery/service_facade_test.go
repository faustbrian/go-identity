package delivery

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// facadeQueue answers each façade call with a fixed result and error, so the
// service's own validation and error classification are the oracle.
type facadeQueue struct {
	serviceQueue
	statusOut    StatusGetResult
	cancelOut    CancelResult
	receiptOut   ReceiptRecordResult
	reconcileOut ReconcileResult
	err          error
}

func (q *facadeQueue) StatusGet(context.Context, StatusGetRequest) (StatusGetResult, error) {
	return q.statusOut, q.err
}
func (q *facadeQueue) Cancel(context.Context, CancelRequest) (CancelResult, error) {
	return q.cancelOut, q.err
}
func (q *facadeQueue) ReceiptRecord(context.Context, ReceiptRecordRequest) (ReceiptRecordResult, error) {
	return q.receiptOut, q.err
}
func (q *facadeQueue) Reconcile(context.Context, ReconcileRequest) (ReconcileResult, error) {
	return q.reconcileOut, q.err
}

type rendererFunc func(context.Context, Message) (RenderedMessage, error)

func (f rendererFunc) Render(ctx context.Context, m Message) (RenderedMessage, error) {
	return f(ctx, m)
}

func noSender() Sender {
	return senderFunc(func(context.Context, Attempt) (DeliveryResult, error) { return DeliveryResult{}, nil })
}

func facadeService(t *testing.T, q Queue) Service {
	t.Helper()
	r, err := NewTemplateRenderer([]Template{plainTemplate()})
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(DefaultConfig(), q, r, noSender())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func cancelledContext() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

var errOpaqueAdapter = errors.New("synthetic-private-adapter-detail")

// Reads classify adapter failures as unavailable, keep stable classes, and
// refuse impossible durable shapes.
func TestServiceStatusGetClassifiesAdapterAnswers(t *testing.T) {
	q := &facadeQueue{}
	s := facadeService(t, q)
	request := StatusGetRequest{TenantID: "tenant", IntentID: "synthetic-intent-0001"}
	if _, err := s.StatusGet(context.Background(), StatusGetRequest{TenantID: "tenant", IntentID: "short"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("malformed intent reached the queue", err)
	}
	if _, err := s.StatusGet(cancelledContext(), request); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled read reached the queue", err)
	}
	for _, c := range []struct {
		err, want error
	}{{ErrNotFound, ErrNotFound}, {ErrForbidden, ErrForbidden}, {errOpaqueAdapter, ErrUnavailable}} {
		q.err = c.err
		if out, err := s.StatusGet(context.Background(), request); err != c.want || out != (StatusGetResult{}) {
			t.Fatalf("status error %v classified as %v", c.err, err)
		}
	}
	q.err = nil
	q.statusOut = StatusGetResult{State: StateDelivered, Terminal: true}
	if _, err := s.StatusGet(context.Background(), request); !errors.Is(err, ErrUnavailable) {
		t.Fatal("a delivered status without an attempt generation was accepted", err)
	}
	q.statusOut.AttemptGeneration = 1
	if out, err := s.StatusGet(context.Background(), request); err != nil || out.State != StateDelivered {
		t.Fatal("a complete delivered status was refused", err)
	}
}

// Mutations classify adapter failures as unknown, keep stable classes, and
// refuse cancellation claims the durable state does not support.
func TestServiceCancelClassifiesAdapterAnswers(t *testing.T) {
	q := &facadeQueue{cancelOut: CancelResult{State: StateCancelled, LocalCancelled: true}}
	s := facadeService(t, q)
	request := CancelRequest{TenantID: "tenant", IntentID: "synthetic-intent-0001", Reason: "user request"}
	if _, err := s.Cancel(context.Background(), CancelRequest{TenantID: "tenant", IntentID: "synthetic-intent-0001"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatal("cancellation without a reason reached the queue", err)
	}
	if _, err := s.Cancel(cancelledContext(), request); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled mutation reached the queue", err)
	}
	for _, c := range []struct {
		err, want error
	}{{ErrConflict, ErrConflict}, {ErrOutcomeUnknown, ErrOutcomeUnknown}, {errOpaqueAdapter, ErrOutcomeUnknown}} {
		q.err = c.err
		if _, err := s.Cancel(context.Background(), request); err != c.want {
			t.Fatalf("cancel error %v classified as %v", c.err, err)
		}
	}
	q.err = nil
	for _, out := range []CancelResult{
		{State: StateDelivered, LocalCancelled: true},
		{State: StateOutcomeUnknown, RemoteCancellationConfirmed: true},
		{State: 0},
	} {
		q.cancelOut = out
		if _, err := s.Cancel(context.Background(), request); !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatal("an unsupported cancellation claim was accepted", out.State, err)
		}
	}
}

func TestServiceReceiptRecordClassifiesAdapterAnswers(t *testing.T) {
	q := &facadeQueue{}
	s := facadeService(t, q)
	request := ReceiptRecordRequest{TenantID: "tenant", IntentID: "synthetic-intent-0001", Provider: "provider", ProviderEventID: "event", Generation: 2, Status: StateDelivered, ObservedAt: time.Now().UTC(), IdempotencyKey: "synthetic-receipt-0001"}
	if _, err := s.ReceiptRecord(cancelledContext(), request); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled receipt reached the queue", err)
	}
	q.err = errOpaqueAdapter
	if _, err := s.ReceiptRecord(context.Background(), request); err != ErrOutcomeUnknown {
		t.Fatal("an opaque receipt failure was not unknown", err)
	}
	q.err = nil
	q.receiptOut = ReceiptRecordResult{State: StateDelivered, Advanced: true, Deduplicated: true}
	if _, err := s.ReceiptRecord(context.Background(), request); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatal("a receipt both advanced and deduplicated was accepted", err)
	}
	q.receiptOut = ReceiptRecordResult{State: StateDelivered, Deduplicated: true}
	if out, err := s.ReceiptRecord(context.Background(), request); err != nil || !out.Deduplicated {
		t.Fatal("a deduplicated receipt was refused", err)
	}
}

func TestServiceReconcileClassifiesAdapterAnswers(t *testing.T) {
	q := &facadeQueue{}
	s := facadeService(t, q)
	request := ReconcileRequest{TenantID: "tenant", IntentID: "synthetic-intent-0001", Generation: 1, IdempotencyKey: "synthetic-reconcile-0001"}
	if _, err := s.Reconcile(cancelledContext(), request); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled reconcile reached the queue", err)
	}
	q.err = errOpaqueAdapter
	if _, err := s.Reconcile(context.Background(), request); err != ErrOutcomeUnknown {
		t.Fatal("an opaque reconcile failure was not unknown", err)
	}
	q.err = nil
	for _, out := range []ReconcileResult{
		{State: StateDelivered, Retryable: true},
		{State: StateRetryWait, Checkpoint: "bad\ncheckpoint"},
	} {
		q.reconcileOut = out
		if _, err := s.Reconcile(context.Background(), request); !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatal("an unsupported reconcile answer was accepted", out.State, err)
		}
	}
	q.reconcileOut = ReconcileResult{State: StateRetryWait, Retryable: true, Checkpoint: "cursor-1"}
	if out, err := s.Reconcile(context.Background(), request); err != nil || out.Checkpoint != "cursor-1" {
		t.Fatal("a retryable reconcile answer was refused", err)
	}
}

// Legacy admission refuses renderer failures and mismatched renders before the
// queue, keeps stable queue classes, and never accepts an impossible result.
func TestServiceLegacyEnqueueClassifiesRenderAndQueueAnswers(t *testing.T) {
	var calls int
	var answer EnqueueResult
	var answerErr error
	q := &serviceQueue{enqueue: func(context.Context, EnqueueRequest) (EnqueueResult, error) {
		calls++
		return answer, answerErr
	}}
	compose := func(r Renderer) Service {
		t.Helper()
		s, err := New(DefaultConfig(), q, r, noSender())
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	request := admissionRequest()
	failing := compose(rendererFunc(func(context.Context, Message) (RenderedMessage, error) { return RenderedMessage{}, errOpaqueAdapter }))
	if _, err := failing.Enqueue(context.Background(), request); err != ErrInvalidInput || calls != 0 {
		t.Fatal("a renderer failure was not invalid input", err)
	}
	expiring := compose(rendererFunc(func(ctx context.Context, _ Message) (RenderedMessage, error) {
		<-ctx.Done()
		return RenderedMessage{}, errOpaqueAdapter
	}))
	deadline, stop := context.WithTimeout(context.Background(), time.Millisecond)
	defer stop()
	if _, err := expiring.Enqueue(deadline, request); !errors.Is(err, context.DeadlineExceeded) || calls != 0 {
		t.Fatal("a render cut off by the deadline was not the deadline", err)
	}
	mismatched := compose(rendererFunc(func(context.Context, Message) (RenderedMessage, error) {
		return RenderedMessage{Channel: ChannelSMS, Locale: "en", Body: "Hello", ContentType: "text/plain"}, nil
	}))
	if _, err := mismatched.Enqueue(context.Background(), request); err != ErrInvalidInput || calls != 0 {
		t.Fatal("a render for another channel reached the queue", err)
	}
	s := facadeService(t, q)
	for _, class := range []error{ErrInvalidInput, ErrForbidden, ErrConflict} {
		answer, answerErr = EnqueueResult{}, class
		if _, err := s.Enqueue(context.Background(), request); err != class {
			t.Fatalf("queue class %v became %v", class, err)
		}
	}
	answerErr = nil
	var unknown AdmissionUnknownError
	for _, impossible := range []EnqueueResult{{State: 99}, {State: CommitCommitted}, {State: CommitNotCommitted, Queued: true}} {
		answer = impossible
		out, err := s.Enqueue(context.Background(), request)
		if !errors.As(err, &unknown) || unknown.CommandID != request.CommandID || out.State != CommitUnknown || out.Queued {
			t.Fatal("an impossible admission result was accepted", impossible.State, err)
		}
	}
	answer = EnqueueResult{State: CommitInProgress}
	if out, err := s.Enqueue(context.Background(), request); !errors.As(err, &unknown) || out.State != CommitInProgress {
		t.Fatal("an in-progress admission was not unknown with its command", err)
	}
	answer = EnqueueResult{State: CommitConflict}
	if out, err := s.Enqueue(context.Background(), request); err != ErrConflict || out.State != CommitConflict {
		t.Fatal("a conflicting admission was not a conflict", err)
	}
}

// Bound admission answers an impossible result as unknown without inventing a
// recovery command.
func TestServiceBoundEnqueueRefusesImpossibleResults(t *testing.T) {
	request := admissionRequest()
	request.Message.Recipient = Recipient{}
	request.Scope = &EnqueueScope{Binding: identity.CommandBinding{CommandID: request.CommandID, TenantID: identity.TenantID(request.TenantID)}}
	q := &boundServiceQueue{serviceQueue: &serviceQueue{backend: QueueBackendPostgreSQL, enqueue: func(context.Context, EnqueueRequest) (EnqueueResult, error) {
		return EnqueueResult{State: CommitCommitted, IntentID: "bad\nintent-identifier"}, nil
	}}}
	s, err := New(DefaultConfig(), q, nil, noSender())
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.Enqueue(context.Background(), request)
	var unknown AdmissionUnknownError
	if err != ErrOutcomeUnknown || errors.As(err, &unknown) || out.State != CommitUnknown || out.IntentID != "" {
		t.Fatal("an impossible bound result was accepted or invented a command", err, out.IntentID)
	}
}

// valueQueue is a non-pointer Queue; composition accepts a collaborator kind
// that cannot be nil.
type valueQueue struct{ *serviceQueue }

func TestNewAcceptsNonNillableCollaborators(t *testing.T) {
	r, err := NewTemplateRenderer([]Template{plainTemplate()})
	if err != nil {
		t.Fatal(err)
	}
	if nilCollaborator(valueQueue{}) {
		t.Fatal("a struct collaborator was reported nil")
	}
	if _, err := New(DefaultConfig(), valueQueue{&serviceQueue{}}, r, noSender()); err != nil {
		t.Fatal("a value-kind queue was refused", err)
	}
}

// A caller cancelling while the legacy renderer runs wins over its successful
// render: the context error returns and the queue is never called.
func TestServiceLegacyEnqueueHonoursCancellationDuringRender(t *testing.T) {
	var calls int
	q := &serviceQueue{enqueue: func(context.Context, EnqueueRequest) (EnqueueResult, error) {
		calls++
		return EnqueueResult{}, nil
	}}
	template, err := NewTemplateRenderer([]Template{plainTemplate()})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s, err := New(DefaultConfig(), q, rendererFunc(func(w context.Context, m Message) (RenderedMessage, error) {
		out, err := template.Render(w, m)
		cancel()
		return out, err
	}), noSender())
	if err != nil {
		t.Fatal(err)
	}
	if out, err := s.Enqueue(ctx, admissionRequest()); !errors.Is(err, context.Canceled) || out != (EnqueueResult{}) || calls != 0 {
		t.Fatal("a render finished after cancellation reached the queue", err, calls)
	}
}
