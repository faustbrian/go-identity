package reference

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	audit "github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
)

func TestCollectAuditExportCountsExactEncodedBytesAndTerminalRows(t *testing.T) {
	fields := []AuditFieldName{AuditActorID}
	row := auditExportCollectRecord(t, "record-a", "tenant-a", 1)
	for _, format := range []AuditExportFormat{AuditExportJSONLines, AuditExportCSV} {
		t.Run(string(format), func(t *testing.T) {
			header, err := auditExportHeader(format, fields)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := encodeAuditExportRecord(format, fields, auditExportCollectProjection(row))
			if err != nil {
				t.Fatal(err)
			}
			want := append(append([]byte(nil), header...), encoded...)
			for _, limits := range []struct {
				records uint32
				bytes   uint64
			}{{1, uint64(len(want))}, {1, auditExportMaxBytes}, {2, uint64(len(want))}} {
				req := auditExportCollectRequest(format)
				req.MaximumRecords, req.MaximumBytes = limits.records, limits.bytes
				got, err := collectAuditExport(context.Background(), req, fields, auditListPosition{},
					auditExportCollectOnce(t, auditExportCollectPage(t, []audit.Record{row}, false)), auditExportCollectProject)
				if err != nil {
					t.Fatal(err)
				}
				if string(got.content) != string(want) || got.digest != sha256.Sum256(want) || got.records != 1 || got.next != (auditListPosition{}) {
					t.Fatal("an exactly consumed terminal row changed bytes, digest, count or completion")
				}
			}
			req := auditExportCollectRequest(format)
			req.MaximumBytes = uint64(len(want) - 1)
			got, err := collectAuditExport(context.Background(), req, fields, auditListPosition{},
				auditExportCollectOnce(t, auditExportCollectPage(t, []audit.Record{row}, false)), auditExportCollectProject)
			if _, ok := errors.AsType[identity.InvalidInputError](err); !ok {
				t.Fatalf("first row that cannot fit must be invalid input, got %v", err)
			}
			auditExportCollectAssertEmpty(t, got)
		})
	}
}

func TestCollectAuditExportResumesBeforeUnencodedTerminalPageRow(t *testing.T) {
	fields := []AuditFieldName{AuditActorID}
	rows := []audit.Record{auditExportCollectRecord(t, "record-a", "tenant-a", 1), auditExportCollectRecord(t, "record-b", "tenant-a", 2)}
	page := auditExportCollectPage(t, rows, false)
	for _, format := range []AuditExportFormat{AuditExportJSONLines, AuditExportCSV} {
		for _, cut := range []string{"records", "bytes"} {
			t.Run(string(format)+"/"+cut, func(t *testing.T) {
				req := auditExportCollectRequest(format)
				header, _ := auditExportHeader(format, fields)
				first, _ := encodeAuditExportRecord(format, fields, auditExportCollectProjection(rows[0]))
				if cut == "records" {
					req.MaximumRecords = 1
				} else {
					// Leave a byte beyond the first row so the next row is tried,
					// rather than stopping only on exact budget equality.
					req.MaximumBytes = uint64(len(header) + len(first) + 1)
				}
				got, err := collectAuditExport(context.Background(), req, fields, auditListPosition{}, auditExportCollectOnce(t, page), auditExportCollectProject)
				if err != nil || got.records != 1 || got.next != auditExportCollectPosition(t, page, rows[0]) {
					t.Fatalf("terminal-page cut skipped an unencoded row: %v", err)
				}
				resumed, err := collectAuditExport(context.Background(), auditExportCollectRequest(format), fields, got.next,
					func(_ context.Context, position auditListPosition) (auditpg.CommittedExportPage, error) {
						if position != got.next {
							t.Fatal("resume lost native handle or exact consumed-row cursor")
						}
						return auditExportCollectPage(t, rows[1:], false), nil
					}, auditExportCollectProject)
				second, _ := encodeAuditExportRecord(format, fields, auditExportCollectProjection(rows[1]))
				want := append(append([]byte(nil), header...), second...)
				if err != nil || string(resumed.content) != string(want) || resumed.records != 1 || resumed.next != (auditListPosition{}) {
					t.Fatalf("resume lost the unencoded terminal row: %v", err)
				}
			})
		}
	}
}

func TestCollectAuditExportContinuesAcrossHiddenWindows(t *testing.T) {
	fields := []AuditFieldName{AuditActorID}
	rows := []audit.Record{auditExportCollectRecord(t, "hidden-a", "tenant-a", 1), auditExportCollectRecord(t, "visible-a", "tenant-a", 2), auditExportCollectRecord(t, "hidden-b", "tenant-a", 3), auditExportCollectRecord(t, "visible-b", "tenant-a", 4)}
	pages := []auditpg.CommittedExportPage{auditExportCollectPage(t, rows[:1], true), auditExportCollectPage(t, rows[1:3], true), auditExportCollectPage(t, rows[3:], false)}
	calls := 0
	got, err := collectAuditExport(context.Background(), auditExportCollectRequest(AuditExportJSONLines), fields, auditListPosition{},
		func(_ context.Context, position auditListPosition) (auditpg.CommittedExportPage, error) {
			if calls > 0 {
				previous := pages[calls-1]
				if position != auditExportCollectPosition(t, previous, previous.Page.Records[len(previous.Page.Records)-1]) {
					t.Fatal("hidden consumed row was not retained as the exact storage continuation")
				}
			}
			if calls >= len(pages) {
				t.Fatal("terminal page caused another fetch")
			}
			page := pages[calls]
			calls++
			return page, nil
		}, func(ctx context.Context, row audit.Record) (AuditProjection, bool, error) {
			if strings.HasPrefix(row.ID(), "hidden") {
				return AuditProjection{}, false, nil
			}
			return auditExportCollectProject(ctx, row)
		})
	first, _ := encodeAuditExportRecord(AuditExportJSONLines, fields, auditExportCollectProjection(rows[1]))
	second, _ := encodeAuditExportRecord(AuditExportJSONLines, fields, auditExportCollectProjection(rows[3]))
	if err != nil || string(got.content) != string(append(first, second...)) || got.records != 2 || calls != 3 || got.next != (auditListPosition{}) {
		t.Fatalf("hidden windows changed output or terminated traversal early: %v", err)
	}
}

func TestCollectAuditExportCanAdvanceHiddenRowsBeforeFirstOversizedRow(t *testing.T) {
	rows := []audit.Record{auditExportCollectRecord(t, "hidden", "tenant-a", 1), auditExportCollectRecord(t, "visible", "tenant-a", 2)}
	page := auditExportCollectPage(t, rows, false)
	req := auditExportCollectRequest(AuditExportJSONLines)
	req.MaximumBytes = 1
	got, err := collectAuditExport(context.Background(), req, []AuditFieldName{AuditActorID}, auditListPosition{}, auditExportCollectOnce(t, page),
		func(ctx context.Context, row audit.Record) (AuditProjection, bool, error) {
			if row.ID() == "hidden" {
				return AuditProjection{}, false, nil
			}
			return auditExportCollectProject(ctx, row)
		})
	if err != nil || len(got.content) != 0 || got.records != 0 || got.next != auditExportCollectPosition(t, page, rows[0]) || got.digest != sha256.Sum256(nil) {
		t.Fatalf("hidden progress was lost before oversized authorized candidate: %v", err)
	}
}

func TestCollectAuditExportCapsRawInspectedRowsIndependently(t *testing.T) {
	for _, terminal := range []bool{false, true} {
		t.Run(fmt.Sprint("terminal=", terminal), func(t *testing.T) {
			fetched, projected := 0, 0
			var last auditListPosition
			got, err := collectAuditExport(context.Background(), auditExportCollectRequest(AuditExportJSONLines), []AuditFieldName{AuditActorID}, auditListPosition{},
				func(_ context.Context, position auditListPosition) (auditpg.CommittedExportPage, error) {
					if position != last || fetched >= 10 {
						t.Fatal("raw scan continued beyond its bound or lost hidden progress")
					}
					rows := make([]audit.Record, 1000)
					for i := range rows {
						index := fetched*1000 + i + 1
						rows[i] = auditExportCollectRecord(t, fmt.Sprintf("record-%05d", index), "tenant-a", index)
					}
					fetched++
					page := auditExportCollectPage(t, rows, !(terminal && fetched == 10))
					last = auditExportCollectPosition(t, page, rows[len(rows)-1])
					return page, nil
				}, func(context.Context, audit.Record) (AuditProjection, bool, error) {
					projected++
					return AuditProjection{}, false, nil
				})
			wantNext := last
			if terminal {
				wantNext = auditListPosition{}
			}
			if err != nil || projected != 10000 || fetched != 10 || got.records != 0 || len(got.content) != 0 || got.next != wantNext {
				t.Fatalf("hidden rows bypassed raw scan ceiling or invented terminal continuation: %v", err)
			}
		})
	}
}

func TestCollectAuditExportRejectsBrokenNativePageProvenance(t *testing.T) {
	rows := []audit.Record{auditExportCollectRecord(t, "record-a", "tenant-a", 1), auditExportCollectRecord(t, "record-b", "tenant-a", 2)}
	valid := auditExportCollectPage(t, rows, true)
	for name, mutate := range map[string]func(*auditpg.CommittedExportPage){
		"missing handle":      func(p *auditpg.CommittedExportPage) { p.Handle = auditpg.QuerySnapshotHandle{} },
		"missing watermark":   func(p *auditpg.CommittedExportPage) { p.Watermark = 0 },
		"oversized watermark": func(p *auditpg.CommittedExportPage) { p.Watermark = 1 << 63 },
		"wrong next watermark": func(p *auditpg.CommittedExportPage) {
			p.Page.Next, _ = audit.NewSnapshotCursor(rows[1].RecordedAt(), rows[1].ID(), p.Watermark+1)
		},
		"next before final row": func(p *auditpg.CommittedExportPage) { p.Page.Next = auditExportCollectPosition(t, *p, rows[0]).after },
		"next after final row": func(p *auditpg.CommittedExportPage) {
			p.Page.Next, _ = audit.NewSnapshotCursor(rows[1].RecordedAt().Add(time.Second), "record-c", p.Watermark)
		},
		"live next": func(p *auditpg.CommittedExportPage) {
			p.Page.Next, _ = audit.NewCursor(rows[1].RecordedAt(), rows[1].ID())
		},
		"duplicate rows": func(p *auditpg.CommittedExportPage) {
			p.Page.Records = []audit.Record{rows[0], rows[0]}
			p.Page.Next = auditExportCollectPosition(t, *p, rows[0]).after
		},
		"reversed rows": func(p *auditpg.CommittedExportPage) {
			p.Page.Records = []audit.Record{rows[1], rows[0]}
			p.Page.Next = auditExportCollectPosition(t, *p, rows[0]).after
		},
		"zero row": func(p *auditpg.CommittedExportPage) {
			p.Page.Records = []audit.Record{{}}
			p.Page.Next = audit.Cursor{}
		},
		"foreign tenant": func(p *auditpg.CommittedExportPage) {
			p.Page.Records = []audit.Record{auditExportCollectRecord(t, "foreign", "tenant-b", 1)}
			p.Page.Next = audit.Cursor{}
		},
		"empty nonterminal":  func(p *auditpg.CommittedExportPage) { p.Page.Records = nil },
		"empty retained cut": func(p *auditpg.CommittedExportPage) { p.Page.Records = nil; p.Page.Next = audit.Cursor{} },
	} {
		t.Run(name, func(t *testing.T) {
			page := valid
			mutate(&page)
			projectedForeign := false
			got, err := collectAuditExport(context.Background(), auditExportCollectRequest(AuditExportJSONLines), []AuditFieldName{AuditActorID}, auditListPosition{}, auditExportCollectOnce(t, page),
				func(ctx context.Context, row audit.Record) (AuditProjection, bool, error) {
					projectedForeign = projectedForeign || row.Context().TenantID() != "tenant-a"
					return auditExportCollectProject(ctx, row)
				})
			if _, ok := errors.AsType[identity.UnavailableError](err); !ok || projectedForeign {
				t.Fatalf("broken native provenance reached disclosure or projector: %v", err)
			}
			auditExportCollectAssertEmpty(t, got)
		})
	}
}

func TestCollectAuditExportRejectsChangedSnapshotOrNonprogressingContinuation(t *testing.T) {
	row := auditExportCollectRecord(t, "record-a", "tenant-a", 1)
	nextRow := auditExportCollectRecord(t, "record-b", "tenant-a", 2)
	first := auditExportCollectPage(t, []audit.Record{row}, true)
	start := auditExportCollectPosition(t, first, row)
	for _, changed := range []string{"handle", "watermark", "repeated row"} {
		t.Run(changed, func(t *testing.T) {
			page := auditExportCollectPage(t, []audit.Record{nextRow}, false)
			switch changed {
			case "handle":
				page.Handle[0]++
			case "watermark":
				page.Watermark++
			case "repeated row":
				page.Page.Records[0] = row
			}
			got, err := collectAuditExport(context.Background(), auditExportCollectRequest(AuditExportJSONLines), []AuditFieldName{AuditActorID}, start, auditExportCollectOnce(t, page), auditExportCollectProject)
			if _, ok := errors.AsType[identity.UnavailableError](err); !ok {
				t.Fatalf("changed or nonprogressing native continuation admitted: %v", err)
			}
			auditExportCollectAssertEmpty(t, got)
		})
	}
}

func TestCollectAuditExportRejectsMismatchedProjectionAndDiscardsPartialDraft(t *testing.T) {
	rows := []audit.Record{auditExportCollectRecord(t, "record-a", "tenant-a", 1), auditExportCollectRecord(t, "record-b", "tenant-a", 2)}
	for name, mutate := range map[string]func(*AuditProjection){
		"record":           func(p *AuditProjection) { p.RecordID = "other" },
		"tenant":           func(p *AuditProjection) { p.TenantID = "tenant-b" },
		"event":            func(p *AuditProjection) { p.EventType = "identity.user.other" },
		"occurred time":    func(p *AuditProjection) { p.OccurredAt = p.OccurredAt.Add(time.Second) },
		"latent redaction": func(p *AuditProjection) { p.Fields[0].Redacted = true },
	} {
		t.Run(name, func(t *testing.T) {
			got, err := collectAuditExport(context.Background(), auditExportCollectRequest(AuditExportJSONLines), []AuditFieldName{AuditActorID}, auditListPosition{}, auditExportCollectOnce(t, auditExportCollectPage(t, rows, false)),
				func(_ context.Context, row audit.Record) (AuditProjection, bool, error) {
					p := auditExportCollectProjection(row)
					if row.ID() == rows[1].ID() {
						mutate(&p)
					}
					return p, true, nil
				})
			if _, ok := errors.AsType[identity.UnavailableError](err); !ok {
				t.Fatalf("mismatched or malformed projection admitted: %v", err)
			}
			auditExportCollectAssertEmpty(t, got)
		})
	}
}

func TestCollectAuditExportNeverEncodesHiddenOrRedactedValues(t *testing.T) {
	rows := []audit.Record{auditExportCollectRecord(t, "hidden", "tenant-a", 1), auditExportCollectRecord(t, "visible", "tenant-a", 2)}
	for _, format := range []AuditExportFormat{AuditExportJSONLines, AuditExportCSV} {
		got, err := collectAuditExport(context.Background(), auditExportCollectRequest(format), []AuditFieldName{AuditActorID}, auditListPosition{}, auditExportCollectOnce(t, auditExportCollectPage(t, rows, false)),
			func(_ context.Context, row audit.Record) (AuditProjection, bool, error) {
				if row.ID() == "hidden" {
					return auditExportCollectProjection(row), false, nil
				}
				p := auditExportCollectProjection(row)
				p.Fields[0] = AuditProjectedField{Name: AuditActorID, Redacted: true}
				return p, true, nil
			})
		if err != nil || got.records != 1 || strings.Contains(string(got.content), "hidden") || strings.Contains(string(got.content), "private-actor") {
			t.Fatalf("hidden record or redacted field leaked: %v", err)
		}
		for _, formatted := range []string{fmt.Sprint(got), fmt.Sprintf("%+v", got), fmt.Sprintf("%#v", got)} {
			if strings.Contains(formatted, "visible") || strings.Contains(formatted, "tenant-a") {
				t.Fatal("draft diagnostic formatting exposed plaintext")
			}
		}
		if encoded, err := json.Marshal(got); err == nil || len(encoded) != 0 {
			t.Fatal("draft allowed implicit plaintext serialization")
		}
	}
}

func TestCollectAuditExportDropsDraftOnDependencyFailureAndCancellation(t *testing.T) {
	row := auditExportCollectRecord(t, "record-a", "tenant-a", 1)
	for _, failure := range []error{errors.New("private dependency detail"), identity.ForbiddenError{}, context.Canceled, context.DeadlineExceeded} {
		t.Run(fmt.Sprintf("%T/%v", failure, failure), func(t *testing.T) {
			got, err := collectAuditExport(context.Background(), auditExportCollectRequest(AuditExportCSV), []AuditFieldName{AuditActorID}, auditListPosition{},
				auditExportCollectOnce(t, auditExportCollectPage(t, []audit.Record{row}, false)),
				func(context.Context, audit.Record) (AuditProjection, bool, error) {
					return AuditProjection{}, false, failure
				})
			if err == nil || strings.Contains(err.Error(), "private") {
				t.Fatal("dependency failed open or disclosed private diagnostics")
			}
			if failure == context.Canceled || failure == context.DeadlineExceeded {
				if !errors.Is(err, failure) {
					t.Fatal("context classification was lost")
				}
			}
			if _, expected := failure.(identity.ForbiddenError); expected {
				if _, ok := errors.AsType[identity.ForbiddenError](err); !ok {
					t.Fatal("typed authorization failure was lost")
				}
			}
			auditExportCollectAssertEmpty(t, got)
		})
	}
	fetched := false
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := collectAuditExport(ctx, auditExportCollectRequest(AuditExportJSONLines), []AuditFieldName{AuditActorID}, auditListPosition{},
		func(context.Context, auditListPosition) (auditpg.CommittedExportPage, error) {
			fetched = true
			return auditpg.CommittedExportPage{}, nil
		}, auditExportCollectProject)
	if !errors.Is(err, context.Canceled) || fetched {
		t.Fatal("cancelled call fetched records")
	}
	auditExportCollectAssertEmpty(t, got)
}

func TestCollectAuditExportRejectsMalformedBoundsAndStartBeforeFetching(t *testing.T) {
	row := auditExportCollectRecord(t, "record-a", "tenant-a", 1)
	native := auditExportCollectPosition(t, auditExportCollectPage(t, []audit.Record{row}, false), row)
	for name, mutate := range map[string]func(*AuditExportRequest, *auditListPosition){
		"zero records":     func(r *AuditExportRequest, _ *auditListPosition) { r.MaximumRecords = 0 },
		"too many records": func(r *AuditExportRequest, _ *auditListPosition) { r.MaximumRecords = 10001 },
		"zero bytes":       func(r *AuditExportRequest, _ *auditListPosition) { r.MaximumBytes = 0 },
		"too many bytes":   func(r *AuditExportRequest, _ *auditListPosition) { r.MaximumBytes = auditExportMaxBytes + 1 },
		"missing tenant":   func(r *AuditExportRequest, _ *auditListPosition) { r.TenantID = "" },
		"cursor only":      func(_ *AuditExportRequest, p *auditListPosition) { *p = native; p.snapshot = [16]byte{} },
		"handle only":      func(_ *AuditExportRequest, p *auditListPosition) { p.snapshot = native.snapshot },
		"live cursor": func(_ *AuditExportRequest, p *auditListPosition) {
			*p = native
			p.after, _ = audit.NewCursor(row.RecordedAt(), row.ID())
		},
	} {
		t.Run(name, func(t *testing.T) {
			req, position := auditExportCollectRequest(AuditExportJSONLines), auditListPosition{}
			mutate(&req, &position)
			fetched := false
			got, err := collectAuditExport(context.Background(), req, []AuditFieldName{AuditActorID}, position,
				func(context.Context, auditListPosition) (auditpg.CommittedExportPage, error) {
					fetched = true
					return auditpg.CommittedExportPage{}, nil
				}, auditExportCollectProject)
			if _, ok := errors.AsType[identity.InvalidInputError](err); !ok || fetched {
				t.Fatalf("malformed collector inputs reached fetch: %v", err)
			}
			auditExportCollectAssertEmpty(t, got)
		})
	}
}

func TestCollectAuditExportEmptyTerminalAndCSVHeaderCeiling(t *testing.T) {
	for _, format := range []AuditExportFormat{AuditExportJSONLines, AuditExportCSV} {
		fields := []AuditFieldName{AuditActorID}
		header, _ := auditExportHeader(format, fields)
		req := auditExportCollectRequest(format)
		if len(header) > 0 {
			req.MaximumBytes = uint64(len(header))
		}
		got, err := collectAuditExport(context.Background(), req, fields, auditListPosition{}, auditExportCollectOnce(t, auditpg.CommittedExportPage{}), auditExportCollectProject)
		if err != nil || string(got.content) != string(header) || got.digest != sha256.Sum256(header) || got.records != 0 || got.next != (auditListPosition{}) {
			t.Fatalf("empty terminal export changed header, digest or completion: %v", err)
		}
		if len(header) == 0 {
			continue
		}
		req.MaximumBytes--
		got, err = collectAuditExport(context.Background(), req, fields, auditListPosition{},
			func(context.Context, auditListPosition) (auditpg.CommittedExportPage, error) {
				t.Fatal("header over budget fetched rows")
				return auditpg.CommittedExportPage{}, nil
			}, auditExportCollectProject)
		if _, ok := errors.AsType[identity.InvalidInputError](err); !ok {
			t.Fatal("oversized CSV header admitted")
		}
		auditExportCollectAssertEmpty(t, got)
	}
}

func auditExportCollectRequest(format AuditExportFormat) AuditExportRequest {
	return AuditExportRequest{TenantID: "tenant-a", Format: format, MaximumRecords: 10000, MaximumBytes: auditExportMaxBytes}
}

func auditExportCollectRecord(t testing.TB, id, tenant string, index int) audit.Record {
	t.Helper()
	return auditExportCollectRecordForTarget(t, id, tenant, index, "identity.user.get", "user")
}

func auditExportCollectRecordForTarget(t testing.TB, id, tenant string, index int, event, subjectType string) audit.Record {
	t.Helper()
	at := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC).Add(time.Duration(index) * time.Microsecond)
	builder, err := audit.NewBuilder(audit.BuilderConfig{Clock: func() time.Time { return at }, IDGenerator: func() (string, error) { return id, nil }})
	if err != nil {
		t.Fatal(err)
	}
	row, err := builder.Build(audit.RecordInput{OccurredAt: at.Add(-time.Hour), Action: event, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: "private-actor"}, Subject: audit.SubjectInput{Type: subjectType, ID: "private-subject"},
		Context: audit.ContextInput{TenantID: tenant}, Changes: audit.ChangeSetInput{NoChange: true}})
	if err != nil {
		t.Fatal(err)
	}
	return row
}

func auditExportCollectProjection(row audit.Record) AuditProjection {
	return AuditProjection{RecordID: identity.AuditID(row.ID()), TenantID: identity.TenantID(row.Context().TenantID()), EventType: row.Action(), OccurredAt: row.OccurredAt(),
		Fields: []AuditProjectedField{{Name: AuditActorID, Value: identity.AttributeScalar{Kind: identity.AttributeString, String: row.Actor().ID()}}}}
}

func auditExportCollectProject(_ context.Context, row audit.Record) (AuditProjection, bool, error) {
	return auditExportCollectProjection(row), true, nil
}

func auditExportCollectPage(t testing.TB, rows []audit.Record, more bool) auditpg.CommittedExportPage {
	t.Helper()
	page := auditpg.CommittedExportPage{Page: audit.Page{Records: rows}, Handle: auditpg.QuerySnapshotHandle{1}, Watermark: 71}
	if more {
		page.Page.Next = auditExportCollectPosition(t, page, rows[len(rows)-1]).after
	}
	return page
}

func auditExportCollectPosition(t testing.TB, page auditpg.CommittedExportPage, row audit.Record) auditListPosition {
	t.Helper()
	cursor, err := audit.NewSnapshotCursor(row.RecordedAt(), row.ID(), page.Watermark)
	if err != nil {
		t.Fatal(err)
	}
	return auditListPosition{after: cursor, snapshot: [16]byte(page.Handle)}
}

func auditExportCollectOnce(t testing.TB, page auditpg.CommittedExportPage) func(context.Context, auditListPosition) (auditpg.CommittedExportPage, error) {
	t.Helper()
	called := false
	return func(context.Context, auditListPosition) (auditpg.CommittedExportPage, error) {
		if called {
			t.Fatal("bounded or terminal export unexpectedly fetched another page")
		}
		called = true
		return page, nil
	}
}

func auditExportCollectAssertEmpty(t testing.TB, got auditExportDraft) {
	t.Helper()
	if !reflect.DeepEqual(got, auditExportDraft{}) {
		t.Fatal("failed collector returned a partial plaintext draft, digest, count or cursor")
	}
}
