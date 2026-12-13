package mfapostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeTOTPStepUpOutputPageRejectsUnboundAdmission(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for _, page := range []UserAnonymizeTOTPStepUpOutputPage{
		{Limit: 0}, {Limit: 65}, {AfterProofID: "invalid", Limit: 1}, {Limit: 1},
	} {
		for _, call := range []context.Context{nil, context.Background(), ctx} {
			for _, consumer := range []string{"identity/mfa", "identity/password"} {
				got, err := EraseUserAnonymizeTOTPStepUpOutputPage(call, nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{ID: consumer}, page)
				if err == nil || got != (UserAnonymizeTOTPStepUpOutputPageResult{}) {
					t.Fatal("unbound step-up page granted output disposal", got, err)
				}
			}
		}
	}
}

func TestUserAnonymizeTOTPStepUpOutputPageCancelledContext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	cancel()
	got, err := EraseUserAnonymizeTOTPStepUpOutputPage(ctx, nil, kernel.UserAnonymizeCascadeScope{}, kernel.UserAnonymizeConsumerSelection{ID: "identity/mfa"}, UserAnonymizeTOTPStepUpOutputPage{Limit: 1})
	if err != context.Canceled || got != (UserAnonymizeTOTPStepUpOutputPageResult{}) {
		t.Fatal("cancelled page reached admission or returned progress", got, err)
	}
}

func TestUserAnonymizeTOTPStepUpOutputPageDiagnosticsAreRedacted(t *testing.T) {
	for _, value := range []any{
		UserAnonymizeTOTPStepUpOutputPage{AfterProofID: "private-proof", Limit: 1},
		UserAnonymizeTOTPStepUpOutputPageResult{NextProofID: "private-proof", Examined: 1, Staged: 1},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if strings.Contains(fmt.Sprintf(verb, value), "private-proof") {
				t.Fatal("step-up page diagnostics disclosed retained native origin")
			}
		}
	}
}

func TestUserAnonymizeTOTPStepUpOutputPageReaderValidatesCompletePrefix(t *testing.T) {
	row := func(id string) stepUpOutputPageTestRow {
		raw, err := base64.RawURLEncoding.DecodeString(id)
		if err != nil {
			t.Fatal(err)
		}
		return stepUpOutputPageTestRow{proof: id, command: raw, purpose: "identity.mfa.totp-verify"}
	}
	first := row("AAAAAAAAAAAAAAAAAAAAAQ")
	second := row("AAAAAAAAAAAAAAAAAAAAAg")
	for _, mode := range []string{"valid", "bad proof", "zero proof", "short command", "mismatched command", "foreign purpose", "duplicate", "before cursor", "malformed lookahead", "too many", "scan failure", "stream failure", "query failure"} {
		t.Run(mode, func(t *testing.T) {
			rows := &stepUpOutputPageTestRows{values: []stepUpOutputPageTestRow{first, second}}
			tx := &stepUpOutputPageTestTx{rows: rows}
			after := ""
			switch mode {
			case "bad proof":
				rows.values[0].proof = "invalid"
			case "zero proof":
				rows.values[0] = row("AAAAAAAAAAAAAAAAAAAAAA")
			case "short command":
				rows.values[0].command = []byte{1}
			case "mismatched command":
				rows.values[0].command = second.command
			case "foreign purpose":
				rows.values[0].purpose = "identity.mfa.enable"
			case "duplicate":
				rows.values[1] = first
			case "before cursor":
				after = second.proof
			case "malformed lookahead":
				rows.values[1].command = first.command
			case "too many":
				rows.values = append(rows.values, row("AAAAAAAAAAAAAAAAAAAAAw"))
			case "scan failure":
				rows.scanErr = errors.New("synthetic scan failure")
			case "stream failure":
				rows.rowErr = errors.New("synthetic stream failure")
			case "query failure":
				tx.queryErr = errors.New("synthetic query failure")
			}
			got, err := readUserAnonymizeTOTPStepUpOutputOrigins(context.Background(), tx, kernel.UserAnonymizeCascadeScope{}, after, 1)
			if mode == "valid" {
				if err != nil || len(got) != 2 || got[0].proof != first.proof || string(got[0].original) != first.proof || got[1].proof != second.proof || string(got[1].original) != second.proof {
					t.Fatal("reader lost canonical original command handoff or lookahead", err)
				}
			} else if err == nil || got != nil {
				t.Fatal("untrusted native metadata supplied a partial output page", err)
			}
			if mode != "query failure" && !rows.closed {
				t.Fatal("reader leaked native proof rows")
			}
		})
	}
}

type stepUpOutputPageTestRow struct {
	proof, purpose string
	command        []byte
}

// Only row streaming is doubled. Native SQL and borrowed transaction behavior
// are exercised by the PostgreSQL storage and Reference witnesses.
type stepUpOutputPageTestRows struct {
	pgx.Rows
	values          []stepUpOutputPageTestRow
	index           int
	closed          bool
	scanErr, rowErr error
}

func (r *stepUpOutputPageTestRows) Next() bool {
	if r.closed || r.index == len(r.values) {
		return false
	}
	r.index++
	return true
}

func (r *stepUpOutputPageTestRows) Scan(dest ...any) error {
	if r.scanErr != nil {
		return r.scanErr
	}
	v := r.values[r.index-1]
	*dest[0].(*string), *dest[1].(*[]byte), *dest[2].(*string) = v.proof, v.command, v.purpose
	return nil
}

func (r *stepUpOutputPageTestRows) Close()     { r.closed = true }
func (r *stepUpOutputPageTestRows) Err() error { return r.rowErr }

type stepUpOutputPageTestTx struct {
	pgx.Tx
	rows     pgx.Rows
	queryErr error
}

func (t *stepUpOutputPageTestTx) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return t.rows, t.queryErr
}
