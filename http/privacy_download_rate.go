package identityhttp

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
)

const (
	privacyExportRequestRateOperation  = "identity.privacy-export.request"
	privacyExportIssueRateOperation    = "identity.privacy-export.download-capability-issue"
	privacyExportDownloadRateOperation = "identity.privacy-export.download"
	privacyExportStatusRateOperation   = "identity.privacy-export.status"
	privacyExportCancelRateOperation   = "identity.privacy-export.cancel"
)

// PrivacyExportSecretRateRequest borrows an authenticated subject. Requests,
// status, cancellation and issuance have no grant. Download requires the original
// verified grant ID and signed lifetime, not a requester-selected dimension.
type PrivacyExportSecretRateRequest struct {
	OperationID   string
	UserID        identity.UserID
	GrantID       string
	GrantLifetime time.Duration
}

// AdmitPrivacyExportIP charges the shared secret IP budget before any original
// session or capability lookup. Retries are new attempts, not free debits.
func (l *KeyedSecretRateLimiter) AdmitPrivacyExportIP(ctx context.Context, facts NetworkFacts, operation string) (AuthRateResult, error) {
	switch operation {
	case privacyExportRequestRateOperation, privacyExportIssueRateOperation, privacyExportDownloadRateOperation, privacyExportStatusRateOperation, privacyExportCancelRateOperation:
	default:
		return AuthRateResult{}, ErrInvalidInput
	}
	return l.admitPrivacyExport(ctx, facts, operation, "", "", 0, true)
}

// AdmitPrivacyExportSubject charges the same subject budget used by other
// secret operations. Download charges the exact grant atomically with the
// subject and must run after verification but before archive I/O or spend.
func (l *KeyedSecretRateLimiter) AdmitPrivacyExportSubject(ctx context.Context, facts NetworkFacts, r PrivacyExportSecretRateRequest) (AuthRateResult, error) {
	if !ascii(string(r.UserID), 128, false) {
		return AuthRateResult{}, ErrInvalidInput
	}
	switch r.OperationID {
	case privacyExportRequestRateOperation, privacyExportIssueRateOperation, privacyExportStatusRateOperation, privacyExportCancelRateOperation:
		if r.GrantID != "" || r.GrantLifetime != 0 {
			return AuthRateResult{}, ErrInvalidInput
		}
	case privacyExportDownloadRateOperation:
		if !rateIdentifier(r.GrantID) || len(r.GrantID) > 128 || r.GrantLifetime < time.Second || r.GrantLifetime > 5*time.Minute || r.GrantLifetime%time.Second != 0 {
			return AuthRateResult{}, ErrInvalidInput
		}
	default:
		return AuthRateResult{}, ErrInvalidInput
	}
	return l.admitPrivacyExport(ctx, facts, r.OperationID, r.UserID, r.GrantID, r.GrantLifetime, false)
}

func (l *KeyedSecretRateLimiter) admitPrivacyExport(ctx context.Context, facts NetworkFacts, operation string, user identity.UserID, grant string, duration time.Duration, ip bool) (AuthRateResult, error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != RealmTenant {
		return AuthRateResult{}, ErrInvalidInput
	}
	if ctx.Err() != nil {
		return AuthRateResult{}, ErrRateUnavailable
	}
	attempt, err := identity.NewCommandID()
	if err != nil {
		return AuthRateResult{}, ErrRateUnavailable
	}
	kind := "privacy-export-subject"
	if ip {
		kind = "privacy-export-ip"
	}
	correlation := l.digest(kind, l.config.Namespace, string(facts.TenantID()), operation, string(attempt))
	return l.admitSecretBuckets(ctx, facts, user, grant, duration, correlation, ip, !ip)
}
