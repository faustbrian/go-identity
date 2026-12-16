package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeMFAOTPLoginOriginalsRejectsInvalidBorrowedInvocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, kind := range []string{"nil-repository", "bad-duration", "nil-context", "unbounded-context", "nil-tx", "typed-nil-tx", "bad-schema", "bad-scope", "zero-limit", "over-limit"} {
		t.Run(kind, func(t *testing.T) {
			repository := &Repository{schema: `"session_store"`, maximumDuration: time.Second}
			call, scope, maximum := ctx, cacheTargetTestScope(), uint16(64)
			var tx pgx.Tx = &mfaOTPOriginTestTx{}
			switch kind {
			case "nil-repository":
				repository = nil
			case "bad-duration":
				repository.maximumDuration = 0
			case "nil-context":
				call = nil
			case "unbounded-context":
				call = context.WithoutCancel(ctx)
			case "nil-tx":
				tx = nil
			case "typed-nil-tx":
				tx = (*mfaOTPOriginTestTx)(nil)
			case "bad-schema":
				repository.schema = `"public"`
			case "bad-scope":
				scope.Generation = 0
			case "zero-limit":
				maximum = 0
			case "over-limit":
				maximum = 1025
			}
			got, more, err := repository.ReadUserAnonymizeMFAOTPLoginOriginals(call, tx, scope, maximum)
			if _, ok := errors.AsType[identity.InvalidInputError](err); !ok || got != nil || more {
				t.Fatal("invalid invocation reached storage or returned candidates", err)
			}
		})
	}
}

func TestUserAnonymizeMFAOTPLoginOriginalsBoundsAllPurposeHistory(t *testing.T) {
	for _, maximum := range []uint16{1, 64, 65, 1024} {
		for _, extra := range []int{0, 1} {
			t.Run(fmt.Sprintf("%d-extra-%d", maximum, extra), func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				tx := &mfaOTPOriginTestTx{ready: true}
				for i := 0; i < int(maximum)+extra; i++ {
					tx.receipts = append(tx.receipts, mfaOTPInputPageTestReceipt{fmt.Sprintf("session-%04d", i), "identity.session.issue", mfaOTPInputPageTestKey()})
				}
				repository := &Repository{schema: `"session_store"`, maximumDuration: time.Second}
				got, more, err := repository.ReadUserAnonymizeMFAOTPLoginOriginals(ctx, tx, cacheTargetTestScope(), maximum)
				if err != nil || len(got) != 0 || more != (extra == 1) {
					t.Fatal("all-purpose bound lost overflow or invented OTP candidates", err)
				}
				if tx.queries != (int(maximum)+63)/64 || tx.largestQuery > 65 {
					t.Fatal("adapter did not preserve the bounded native prefix reader")
				}
			})
		}
	}
}

func TestUserAnonymizeMFAOTPLoginOriginalsFailsWithoutProgress(t *testing.T) {
	for _, kind := range []string{"cancelled", "missing-index", "query-error", "bad-receipt", "later-page-error"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			tx := &mfaOTPOriginTestTx{ready: true}
			for i := 0; i < 65; i++ {
				tx.receipts = append(tx.receipts, mfaOTPInputPageTestReceipt{fmt.Sprintf("session-%04d", i), "identity.session.issue", mfaOTPInputPageTestKey()})
			}
			switch kind {
			case "cancelled":
				cancel()
			case "missing-index":
				tx.ready = false
			case "query-error":
				tx.failQuery = 1
			case "later-page-error":
				tx.failQuery = 2
			case "bad-receipt":
				tx.receipts[0].key = []byte{1}
			}
			repository := &Repository{schema: `"session_store"`, maximumDuration: time.Second}
			got, more, err := repository.ReadUserAnonymizeMFAOTPLoginOriginals(ctx, tx, cacheTargetTestScope(), 65)
			if err == nil || got != nil || more {
				t.Fatal("failed read returned plausible progress")
			}
			if kind == "cancelled" && tx.queries != 0 {
				t.Fatal("cancelled call reached receipt storage")
			}
		})
	}
}

// Only non-OTP lineage is simulated here. Committed OTP-positive proof requires
// Reference's native login ceremony, not manufactured receipts.
type mfaOTPOriginTestTx struct {
	pgx.Tx
	ready                            bool
	receipts                         []mfaOTPInputPageTestReceipt
	queries, largestQuery, failQuery int
}

func (tx *mfaOTPOriginTestTx) QueryRow(context.Context, string, ...any) pgx.Row {
	return mfaOTPInputPageReadyRow{&mfaOTPInputPageReader{ready: tx.ready}}
}

func (tx *mfaOTPOriginTestTx) Query(_ context.Context, _ string, args ...any) (pgx.Rows, error) {
	tx.queries++
	if tx.queries == tx.failQuery {
		return nil, errors.New("private storage failure")
	}
	if args[0] != "cache-tenant" || args[1] != "cache-subject" {
		return nil, errors.New("wrong subject")
	}
	after, limit := args[2].(string), int(args[3].(int32))
	if limit > tx.largestQuery {
		tx.largestQuery = limit
	}
	rows := &mfaOTPInputPageRows{}
	for _, receipt := range tx.receipts {
		if receipt.id > after && len(rows.receipts) < limit {
			rows.receipts = append(rows.receipts, receipt)
		}
	}
	return rows, nil
}
