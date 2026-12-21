package anonymous

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// UpgradeRecoverySource authenticates both original possessions and reconciles
// the original upgrade commands. The native Upgrader implements this port. A
// committed result must retain its exact authenticated Preparation and Recovery;
// request structure or a caller-selected mapping is not commit evidence.
type UpgradeRecoverySource interface {
	RecoverUpgrade(context.Context, UpgradeRecoveryRequest) (UpgradeResult, error)
}

// UpgradeRecord is an authority-issued committed source/target mapping. Only
// UpgradeNotifier supplies it to the selected hook after original-command
// recovery. Construction alone grants no authority. The hook's stable apply-once
// key is (TenantID, CommandID), for identity.anonymous.upgrade; delivery attempts
// never allocate a new event identity. Fields are sensitive: do not log them.
type UpgradeRecord struct {
	TenantID  identity.TenantID
	CommandID identity.CommandID
	Source    identity.SubjectID
	Target    identity.UserID
}

// UpgradeHook observes a committed mapping outside any identity transaction.
// The application must durably apply its effect once per (TenantID, CommandID)
// in its own effect transaction, including when a prior invocation returned an
// error after applying. Concurrent attempts may carry the same record. The hook
// must honor its bounded context and be concurrency-safe; it must never log the
// mapping or credentials. No callback runs automatically during Upgrade.
type UpgradeHook func(context.Context, UpgradeRecord) error

// ErrUpgradeHook redacts callback failure. The accompanying result still reports
// a committed upgrade; retry NotifyUpgrade with original possession, not Upgrade.
const ErrUpgradeHook Error = "identity.anonymous.upgrade_hook_failed"

// UpgradeNotificationResult separates notification delivery from the durable
// upgrade outcome. Record is present only after exact committed recovery. It
// contains no session, bearer, CSRF or target proof. Notified means the callback
// acknowledged this attempt, not that the notifier owns a durable delivery log.
type UpgradeNotificationResult struct {
	Outcome    identity.CommitOutcome
	Record     UpgradeRecord
	Notified   bool
	RetryAfter time.Duration
}

// UpgradeNotifier owns immutable explicit hook selection, no storage, goroutine,
// session issuance, transaction, deduplication ledger or automatic retry. Zero
// denies. Calls may run concurrently if both injected collaborators permit it.
type UpgradeNotifier struct {
	recovery UpgradeRecoverySource
	hook     UpgradeHook
	maximum  time.Duration
}

// NewUpgradeNotifier selects a real original-command recovery owner and explicit
// idempotent application hook. maximum must be positive and bounds both recovery
// and callback together; an earlier caller deadline always wins. The constructor
// performs no IO and borrows collaborators for the notifier's calling lifetime.
func NewUpgradeNotifier(recovery UpgradeRecoverySource, hook UpgradeHook, maximum time.Duration) (*UpgradeNotifier, error) {
	if recovery == nil || hook == nil || maximum <= 0 {
		return nil, ErrInvalidInput
	}
	return &UpgradeNotifier{recovery: recovery, hook: hook, maximum: maximum}, nil
}

// NotifyUpgrade authenticates and reconciles the original upgrade before calling
// the selected hook once. Unknown/not-committed/conflict outcomes never notify.
// Every retry rechecks original disclosure authority and passes the same mapping
// and command key; it cannot reexecute upgrade, transfer data or reveal a session.
// Hook failure (including panic) is redacted without changing the commit outcome.
// The hook may already have applied: use its application-owned apply-once key.
func (n *UpgradeNotifier) NotifyUpgrade(ctx context.Context, r UpgradeRecoveryRequest) (out UpgradeNotificationResult, err error) {
	if ctx == nil || n == nil || n.recovery == nil || n.hook == nil || n.maximum <= 0 || r.Validate() != nil {
		return out, ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, n.maximum)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return out, err
	}
	recovered, err := n.recovery.RecoverUpgrade(ctx, r)
	if err != nil {
		// Native recovery may report Unknown together with UnknownCommitError.
		// Preserve its outcome only when the original correlations agree.
		if recovered.Preparation == r.Preparation && recovered.Recovery == r.Recovery {
			out.Outcome, out.RetryAfter = recovered.Outcome, recovered.RetryAfter
		}
		return out, err
	}
	if recovered.Preparation != r.Preparation || recovered.Recovery != r.Recovery {
		return out, identity.UnavailableError{}
	}
	out.Outcome, out.RetryAfter = recovered.Outcome, recovered.RetryAfter
	if recovered.Outcome != identity.CommitOutcomeCommitted {
		return out, nil
	}
	q := recovered.Recovery
	out.Record = UpgradeRecord{TenantID: q.TenantID, CommandID: q.CommandID, Source: identity.SubjectID(q.RecordID), Target: q.UserID}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	defer func() {
		if recover() != nil {
			err = ErrUpgradeHook
		}
	}()
	if err := n.hook(ctx, out.Record); err != nil {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		return out, ErrUpgradeHook
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	out.Notified = true
	return out, nil
}

func (UpgradeRecord) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("anonymous.UpgradeRecord(redacted)"))
}
func (UpgradeRecord) MarshalJSON() ([]byte, error) { return nil, ErrDisclosure }
func (UpgradeRecord) MarshalText() ([]byte, error) { return nil, ErrDisclosure }
func (UpgradeRecord) LogValue() slog.Value {
	return slog.StringValue("anonymous.UpgradeRecord(redacted)")
}
func (UpgradeNotificationResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("anonymous.UpgradeNotificationResult(redacted)"))
}
func (UpgradeNotificationResult) MarshalJSON() ([]byte, error) { return nil, ErrDisclosure }
func (UpgradeNotificationResult) MarshalText() ([]byte, error) { return nil, ErrDisclosure }
func (UpgradeNotificationResult) LogValue() slog.Value {
	return slog.StringValue("anonymous.UpgradeNotificationResult(redacted)")
}
func (*UpgradeNotifier) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("anonymous.UpgradeNotifier(redacted)"))
}
func (*UpgradeNotifier) MarshalJSON() ([]byte, error) { return nil, ErrDisclosure }
func (*UpgradeNotifier) MarshalText() ([]byte, error) { return nil, ErrDisclosure }
