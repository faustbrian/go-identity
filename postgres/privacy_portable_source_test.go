package postgres

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	identity "github.com/faustbrian/go-identity"
)

func TestPrivacyPortableSourceOwnsSmallBufferWithoutReadingAtConstruction(t *testing.T) {
	source := &privacyPortableSourceReader{source: strings.NewReader(`[{}]`)}
	callerBuffer := bufio.NewReaderSize(source, 64<<10)
	reader := newPrivacyPortableSourceReader(callerBuffer)
	if reader == callerBuffer || reader.Size() != 4096 || source.bytes != 0 {
		t.Fatalf("source buffer was reused, oversized or read at construction: size=%d, read=%d", reader.Size(), source.bytes)
	}
}

func TestPrivacyPortableSourceReadsOriginalRows(t *testing.T) {
	rows := []string{
		`{"id":"one","name":"braces } { [ ] quote \" slash \\ tail"}`,
		`{"id":"two","roles":["admin","member"],"name":"ä"}`,
	}
	source := "[" + strings.Join(rows, ",") + "]"
	for name, reader := range map[string]io.Reader{
		"buffered":      strings.NewReader(source),
		"one byte":      iotest.OneByteReader(strings.NewReader(source)),
		"data with EOF": iotest.DataErrReader(strings.NewReader(source)),
	} {
		t.Run(name, func(t *testing.T) {
			var found [][]byte
			for row, err := range readPrivacyPortableSourceRows(t.Context(), reader, false) {
				if err != nil {
					t.Fatal(err)
				}
				found = append(found, row)
			}
			if len(found) != len(rows) {
				t.Fatalf("got %d rows, want %d", len(found), len(rows))
			}
			for i, row := range found {
				if string(row) != rows[i] {
					t.Fatalf("row %d changed or reused: %q", i, row)
				}
			}
		})
	}
}

func TestPrivacyPortableSourceReadsExplicitSingleton(t *testing.T) {
	const journal = `{"checkpoint":3,"consentNoticeVersion":1,"locale":"fi","version":2}`
	rows, err := collectPrivacyPortableSource(t.Context(), strings.NewReader(journal), true)
	if err != nil || len(rows) != 1 || rows[0] != journal {
		t.Fatalf("singleton journal changed: %q, %v", rows, err)
	}
}

func TestPrivacyPortableSourceDoesNotReserveMaximumForTinyRows(t *testing.T) {
	for row, err := range readPrivacyPortableSourceRows(t.Context(), strings.NewReader(`[{},{}]`), false) {
		if err != nil {
			t.Fatal(err)
		}
		if string(row) != `{}` || cap(row) > 256 {
			t.Fatalf("tiny row reserved disproportionate storage: length=%d, capacity=%d", len(row), cap(row))
		}
	}
}

func TestPrivacyPortableSourceRejectsInvalidFramingAndJSON(t *testing.T) {
	for name, source := range map[string]string{
		"empty": "", "empty array": "[]", "scalar": "true", "null": "null",
		"object without singleton": `{}`, "array item": `[[]]`, "scalar item": `[1]`,
		"leading whitespace": ` [{}]`, "after opening whitespace": `[ {}]`,
		"between rows whitespace": `[{}, {}]`, "before close whitespace": `[{} ]`,
		"trailing whitespace": "[{}]\n", "inside row whitespace": `[{"id": "one"}]`,
		"trailing data": `[{}]x`, "second document": `[{}][{}]`,
		"missing comma": `[{}{}]`, "leading comma": `[,{}]`, "trailing comma": `[{},]`,
		"missing array close": `[{} b`, "truncated array": `[{}好`, "truncated row": `[{`,
		"unterminated string": `[{"id":"a}`, "invalid escape": `[{"id":"\q"}]`,
		"missing colon": `[{"id""a"}]`, "unclosed nested array": `[{"roles":[}]`,
		"unclosed nested object": `[{"object":{]`,
		"invalid UTF-8":          "[{\"id\":\"\xff\"}]", "control in string": "[{\"id\":\"\n\"}]",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := collectPrivacyPortableSource(t.Context(), iotest.OneByteReader(strings.NewReader(source)), false)
			if !errors.Is(err, identity.ErrInvalidPrivacyExportFragment) {
				t.Fatalf("invalid source accepted or wrong error: %v", err)
			}
		})
	}
	for name, source := range map[string]string{
		"array": `[{}]`, "empty": "", "scalar": `1`, "truncated": `{`,
		"trailing": `{}x`, "second object": `{}{}`, "trailing whitespace": `{} `,
	} {
		t.Run("singleton/"+name, func(t *testing.T) {
			_, err := collectPrivacyPortableSource(t.Context(), strings.NewReader(source), true)
			if !errors.Is(err, identity.ErrInvalidPrivacyExportFragment) {
				t.Fatalf("invalid singleton accepted or wrong error: %v", err)
			}
		})
	}
}

func TestPrivacyPortableSourceBoundsCompleteAndUnresolvedRows(t *testing.T) {
	const maximumRowBytes = 32 << 10
	const prefix, suffix = `{"value":"`, `"}`
	for _, singleton := range []bool{false, true} {
		for _, size := range []int{maximumRowBytes, maximumRowBytes + 1} {
			row := prefix + strings.Repeat("x", size-len(prefix)-len(suffix)) + suffix
			source := row
			if !singleton {
				source = "[" + row + "]"
			}
			rows, err := collectPrivacyPortableSource(t.Context(), strings.NewReader(source), singleton)
			if size == maximumRowBytes {
				if err != nil || len(rows) != 1 || rows[0] != row {
					t.Fatalf("bounded row rejected: singleton=%v, error=%v", singleton, err)
				}
			} else if !errors.Is(err, identity.ErrInvalidPrivacyExportFragment) || len(rows) != 0 {
				t.Fatalf("oversized row released: singleton=%v, rows=%d, error=%v", singleton, len(rows), err)
			}
		}
	}
	reader := &privacyPortableSourceReader{source: strings.NewReader("[" + prefix + strings.Repeat("x", 1<<20))}
	_, err := collectPrivacyPortableSource(t.Context(), reader, false)
	if !errors.Is(err, identity.ErrInvalidPrivacyExportFragment) || reader.bytes > maximumRowBytes+4096 {
		t.Fatalf("unresolved row was not bounded: read=%d, error=%v", reader.bytes, err)
	}
}

func TestPrivacyPortableSourceReportsLaterFailureAfterEarlierRows(t *testing.T) {
	rows, err := collectPrivacyPortableSource(t.Context(), strings.NewReader(`[{"id":"one"},{"id":]`), false)
	if len(rows) != 1 || rows[0] != `{"id":"one"}` || !errors.Is(err, identity.ErrInvalidPrivacyExportFragment) {
		t.Fatalf("later corruption became successful partial data: %q, %v", rows, err)
	}
}

func TestPrivacyPortableSourceStopsOnConsumerStopAndDoesNotCloseReader(t *testing.T) {
	reader := &privacyPortableSourceReader{source: strings.NewReader(`[{},` + strings.Repeat("x", 1<<20))}
	yields := 0
	for _, err := range readPrivacyPortableSourceRows(t.Context(), reader, false) {
		if err != nil {
			t.Fatal(err)
		}
		yields++
		break
	}
	if yields != 1 || reader.bytes > 4096 || reader.closed {
		t.Fatalf("early stop consumed or closed caller input: yields=%d, read=%d, closed=%v", yields, reader.bytes, reader.closed)
	}
}

func TestPrivacyPortableSourceObservesCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	reader := &privacyPortableSourceReader{source: strings.NewReader(`[{}]`)}
	rows, err := collectPrivacyPortableSource(ctx, reader, false)
	if len(rows) != 0 || !errors.Is(err, context.Canceled) || reader.bytes != 0 {
		t.Fatalf("cancelled iteration read input: %q, %v, read=%d", rows, err, reader.bytes)
	}
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	rows = nil
	err = nil
	for row, nextErr := range readPrivacyPortableSourceRows(ctx, strings.NewReader(`[{},{}]`), false) {
		if nextErr != nil {
			err = nextErr
			continue
		}
		rows = append(rows, string(row))
		cancel()
	}
	if len(rows) != 1 || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation between rows was ignored: %q, %v", rows, err)
	}
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	reader = &privacyPortableSourceReader{source: strings.NewReader(`[{}]`), afterRead: cancel}
	rows, err = collectPrivacyPortableSource(ctx, reader, false)
	if len(rows) != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation during read released data: %q, %v", rows, err)
	}
}

func TestPrivacyPortableSourceRedactsReadFailuresAndRequiresEOF(t *testing.T) {
	secret := errors.New("private object key and source details")
	for name, source := range map[string]string{
		"before data": "", "during row": `[{"id":"a`, "after complete array": `[{}]`,
	} {
		t.Run(name, func(t *testing.T) {
			reader := &privacyPortableSourceReader{source: strings.NewReader(source), finalError: secret}
			_, err := collectPrivacyPortableSource(t.Context(), reader, false)
			var unavailable identity.UnavailableError
			if !errors.As(err, &unavailable) || errors.Is(err, secret) || strings.Contains(err.Error(), "private") || reader.closed {
				t.Fatalf("source failure leaked, became EOF, or closed caller reader: %v", err)
			}
		})
	}
}

func TestPrivacyPortableSourceRejectsMissingInputs(t *testing.T) {
	for _, input := range []struct {
		ctx    context.Context
		reader io.Reader
	}{{nil, strings.NewReader(`[{}]`)}, {t.Context(), nil}} {
		rows, err := collectPrivacyPortableSource(input.ctx, input.reader, false)
		if len(rows) != 0 || !errors.Is(err, identity.ErrInvalidPrivacyExportFragment) {
			t.Fatalf("missing input admitted: %q, %v", rows, err)
		}
	}
}

func collectPrivacyPortableSource(ctx context.Context, reader io.Reader, singleton bool) ([]string, error) {
	var rows []string
	for row, err := range readPrivacyPortableSourceRows(ctx, reader, singleton) {
		if err != nil {
			return rows, err
		}
		rows = append(rows, string(row))
	}
	return rows, nil
}

type privacyPortableSourceReader struct {
	source     *strings.Reader
	finalError error
	afterRead  func()
	bytes      int
	closed     bool
}

func (r *privacyPortableSourceReader) Read(p []byte) (int, error) {
	n, err := r.source.Read(p)
	r.bytes += n
	if r.afterRead != nil {
		r.afterRead()
	}
	if err == io.EOF && r.finalError != nil {
		return n, r.finalError
	}
	return n, err
}

func (r *privacyPortableSourceReader) Close() error {
	r.closed = true
	return nil
}
