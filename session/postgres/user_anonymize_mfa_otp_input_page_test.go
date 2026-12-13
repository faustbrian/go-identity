package postgres

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeMFAOTPInputPageRejectsInvalidBorrowedInvocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	selection := kernel.UserAnonymizeMFAOTPInputSelection{Contract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}, RetentionPolicyVersion: 7}
	for _, kind := range []string{"nil-repository", "unconfigured-repository", "nil-transaction", "typed-nil-transaction", "nil-context", "unbounded-context", "bad-schema", "bad-scope", "bad-contract", "bad-retention", "bad-cursor", "zero-limit", "over-limit"} {
		t.Run(kind, func(t *testing.T) {
			repository := &Repository{schema: `"session_store"`, maximumDuration: time.Second}
			call, scope, selected := ctx, cacheTargetTestScope(), selection
			page := UserAnonymizeMFAOTPInputPage{Limit: 1}
			var tx pgx.Tx = &borrowedSessionCompletionTestTx{}
			switch kind {
			case "nil-repository":
				repository = nil
			case "unconfigured-repository":
				repository = &Repository{}
			case "nil-transaction":
				tx = nil
			case "typed-nil-transaction":
				tx = (*borrowedSessionCompletionTestTx)(nil)
			case "nil-context":
				call = nil
			case "unbounded-context":
				call = context.WithoutCancel(ctx)
			case "bad-schema":
				repository.schema = `"public"`
			case "bad-scope":
				scope.Generation = 0
			case "bad-contract":
				selected.Contract.Fingerprint = [32]byte{}
			case "bad-retention":
				selected.RetentionPolicyVersion = 0
			case "bad-cursor":
				page.AfterSessionID = "bad cursor"
			case "zero-limit":
				page.Limit = 0
			case "over-limit":
				page.Limit = 65
			}
			got, err := repository.EraseUserAnonymizeMFAOTPInputPage(call, tx, scope, selected, page)
			if _, ok := errors.AsType[identity.InvalidInputError](err); !ok || got != (UserAnonymizeMFAOTPInputPageResult{}) {
				t.Fatal("invalid borrowed invocation reached native storage or returned progress", err)
			}
		})
	}
}

func TestUserAnonymizeMFAOTPInputPageReadsAllPurposePrefixBeforeFiltering(t *testing.T) {
	for _, limit := range []uint16{1, 2, 64} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			rows := &mfaOTPInputPageRows{}
			for i := 0; i < int(limit)+1; i++ {
				rows.receipts = append(rows.receipts, mfaOTPInputPageTestReceipt{fmt.Sprintf("session-%03d", i), "identity.session.issue", mfaOTPInputPageTestKey()})
			}
			rows.receipts[0].purpose = "identity.mfa.otp-verify"
			reader := &mfaOTPInputPageReader{ready: true, rows: rows}
			got, err := readMFAOTPInputReceiptPage(t.Context(), reader, "session_store", cacheTargetTestScope(), UserAnonymizeMFAOTPInputPage{Limit: limit})
			if err != nil || len(got) != int(limit)+1 || reader.rows.scanned != int(limit)+1 || !reader.rows.closed {
				t.Fatal("native receipt prefix was filtered, truncated or left open", err)
			}
			if !reflect.DeepEqual(reader.args, []any{"cache-tenant", "cache-subject", "", int32(limit + 1)}) {
				t.Fatal("receipt query lost exact subject or bounded lookahead")
			}
			if strings.Contains(reader.query, "purpose=") || strings.Contains(reader.query, "purpose =") {
				t.Fatal("OTP filtering happened before the all-purpose prefix bound")
			}
			rows.receipts[0].key[0] = 9
			if got[0].command[0] != 1 {
				t.Fatal("retained command identity aliases driver storage")
			}
		})
	}
}

func TestUserAnonymizeMFAOTPInputReceiptPageFailsClosed(t *testing.T) {
	for name, change := range map[string]func(*mfaOTPInputPageReader){
		"missing-index":   func(r *mfaOTPInputPageReader) { r.ready = false },
		"catalog-error":   func(r *mfaOTPInputPageReader) { r.readyErr = errors.New("private") },
		"query-error":     func(r *mfaOTPInputPageReader) { r.queryErr = errors.New("private") },
		"scan-error":      func(r *mfaOTPInputPageReader) { r.rows.scanErr = errors.New("private") },
		"iteration-error": func(r *mfaOTPInputPageReader) { r.rows.err = errors.New("private") },
		"bad-command":     func(r *mfaOTPInputPageReader) { r.rows.receipts[0].key = []byte{1} },
		"zero-command":    func(r *mfaOTPInputPageReader) { r.rows.receipts[0].key = make([]byte, 16) },
		"bad-session":     func(r *mfaOTPInputPageReader) { r.rows.receipts[0].id = "bad id" },
		"bad-purpose":     func(r *mfaOTPInputPageReader) { r.rows.receipts[0].purpose = "" },
		"before-cursor":   func(r *mfaOTPInputPageReader) { r.rows.receipts[0].id = "session-a" },
		"bad-lookahead": func(r *mfaOTPInputPageReader) {
			r.rows.receipts = append(r.rows.receipts, mfaOTPInputPageTestReceipt{"bad id", "identity.session.issue", mfaOTPInputPageTestKey()})
		},
		"duplicate": func(r *mfaOTPInputPageReader) { r.rows.receipts = append(r.rows.receipts, r.rows.receipts[0]) },
		"unbounded": func(r *mfaOTPInputPageReader) {
			r.rows.receipts = append(r.rows.receipts, mfaOTPInputPageTestReceipt{"session-c", "identity.session.issue", mfaOTPInputPageTestKey()}, mfaOTPInputPageTestReceipt{"session-d", "identity.session.issue", mfaOTPInputPageTestKey()})
		},
	} {
		t.Run(name, func(t *testing.T) {
			reader := &mfaOTPInputPageReader{ready: true, rows: &mfaOTPInputPageRows{receipts: []mfaOTPInputPageTestReceipt{{"session-b", "identity.mfa.otp-verify", mfaOTPInputPageTestKey()}}}}
			change(reader)
			got, err := readMFAOTPInputReceiptPage(t.Context(), reader, "session_store", cacheTargetTestScope(), UserAnonymizeMFAOTPInputPage{AfterSessionID: "session-a", Limit: 1})
			if _, ok := errors.AsType[identity.UnavailableError](err); !ok || got != nil || strings.Contains(err.Error(), "private") {
				t.Fatal("missing or corrupt native lineage returned a plausible prefix", err)
			}
			if !reader.ready && reader.query != "" {
				t.Fatal("receipt storage was inspected before the physical index prerequisite")
			}
		})
	}
}

func mfaOTPInputPageTestKey() []byte { key := make([]byte, 16); key[0] = 1; return key }

func TestUserAnonymizeMFAOTPInputPageCancellationPrecedesBorrowedIO(t *testing.T) {
	repository := &Repository{schema: `"session_store"`, maximumDuration: time.Second}
	selection := kernel.UserAnonymizeMFAOTPInputSelection{Contract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}, RetentionPolicyVersion: 7}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	cancel()
	got, err := repository.EraseUserAnonymizeMFAOTPInputPage(ctx, &borrowedSessionCompletionTestTx{}, cacheTargetTestScope(), selection, UserAnonymizeMFAOTPInputPage{Limit: 1})
	if _, ok := errors.AsType[identity.CancelledError](err); !ok || got != (UserAnonymizeMFAOTPInputPageResult{}) {
		t.Fatal("cancelled call queried or closed the borrowed transaction", err)
	}
}

func TestUserAnonymizeMFAOTPInputPageRedactsCursor(t *testing.T) {
	for _, value := range []any{UserAnonymizeMFAOTPInputPage{AfterSessionID: "private-session", Limit: 1}, UserAnonymizeMFAOTPInputPageResult{NextSessionID: "private-session", More: true}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
			if strings.Contains(fmt.Sprintf(format, value), "private-session") {
				t.Fatal("default page formatting disclosed the private continuation")
			}
		}
	}
}

func TestUserAnonymizeMFAOTPInputPageStorageRejectsUnconfiguredRepository(t *testing.T) {
	for _, repository := range []*Repository{nil, {}, {schema: `"session_store"`, maximumDuration: time.Second}} {
		for _, ctx := range []context.Context{nil, t.Context()} {
			if _, ok := errors.AsType[identity.InvalidInputError](repository.CheckUserAnonymizeMFAOTPInputStorage(ctx)); !ok {
				t.Fatal("unconfigured readiness reached storage")
			}
		}
	}
}

type mfaOTPInputPageTestReceipt struct {
	id, purpose string
	key         []byte
}
type mfaOTPInputPageReader struct {
	ready              bool
	readyErr, queryErr error
	rows               *mfaOTPInputPageRows
	query              string
	args               []any
}

func (r *mfaOTPInputPageReader) QueryRow(context.Context, string, ...any) pgx.Row {
	return mfaOTPInputPageReadyRow{r}
}
func (r *mfaOTPInputPageReader) Query(_ context.Context, query string, args ...any) (pgx.Rows, error) {
	r.query, r.args = query, args
	return r.rows, r.queryErr
}

type mfaOTPInputPageReadyRow struct{ reader *mfaOTPInputPageReader }

func (r mfaOTPInputPageReadyRow) Scan(dest ...any) error {
	*dest[0].(*bool) = r.reader.ready
	return r.reader.readyErr
}

type mfaOTPInputPageRows struct {
	pgx.Rows
	receipts     []mfaOTPInputPageTestReceipt
	scanned      int
	closed       bool
	scanErr, err error
}

func (r *mfaOTPInputPageRows) Next() bool { return r.scanned < len(r.receipts) }
func (r *mfaOTPInputPageRows) Scan(dest ...any) error {
	receipt := r.receipts[r.scanned]
	r.scanned++
	*dest[0].(*string), *dest[1].(*string), *dest[2].(*[]byte) = receipt.id, receipt.purpose, receipt.key
	return r.scanErr
}
func (r *mfaOTPInputPageRows) Close()     { r.closed = true }
func (r *mfaOTPInputPageRows) Err() error { return r.err }
