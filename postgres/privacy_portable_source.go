package postgres

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"iter"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
)

// Match the root portable V1 row contract before JSON validation allocates
// parser state; a staged source can be much larger than one portable row.
const privacyPortableSourceMaximumRowBytes = 32 << 10

// readPrivacyPortableSourceRows preserves the original compact DATA rows for
// the portable renderer's field, canonical-byte and retained-digest checks.
// Only the existing i18n journal uses singleton object framing. Earlier rows
// are provisional: a later error invalidates the entire source. The caller
// owns the reader, and stopping iteration performs no further reads or close.
// The caller must bound source-side buffering/prefetch and unblock source reads
// on cancellation; this iterator checks cancellation around each source read.
func readPrivacyPortableSourceRows(ctx context.Context, source io.Reader, singleton bool) iter.Seq2[[]byte, error] {
	return func(yield func([]byte, error) bool) {
		if ctx == nil || source == nil {
			yield(nil, identity.ErrInvalidPrivacyExportFragment)
			return
		}
		reader := privacyPortableSourceScanner{ctx: ctx, source: newPrivacyPortableSourceReader(source)}
		if err := reader.rows(singleton, yield); err != nil {
			yield(nil, err)
		}
	}
}

func newPrivacyPortableSourceReader(source io.Reader) *bufio.Reader {
	// Hide a caller's *bufio.Reader so NewReaderSize cannot reuse its larger
	// buffer. Only this owned layer is bounded; source-side reads remain owned
	// by the caller and may have their own buffering.
	return bufio.NewReaderSize(struct{ io.Reader }{source}, 4096)
}

type privacyPortableSourceScanner struct {
	ctx    context.Context
	source *bufio.Reader
}

func (s *privacyPortableSourceScanner) rows(singleton bool, yield func([]byte, error) bool) error {
	first, err := s.readByte()
	if err != nil {
		return privacyPortableSourceSyntaxError(err)
	}
	if !singleton {
		if first != '[' {
			return identity.ErrInvalidPrivacyExportFragment
		}
		first, err = s.readByte()
		if err != nil {
			return privacyPortableSourceSyntaxError(err)
		}
	}
	for {
		if first != '{' {
			return identity.ErrInvalidPrivacyExportFragment
		}
		row, err := s.object()
		if err != nil {
			return err
		}
		if !yield(row, nil) {
			return nil
		}
		if singleton {
			return s.end()
		}
		delimiter, err := s.readByte()
		if err != nil {
			return privacyPortableSourceSyntaxError(err)
		}
		switch delimiter {
		case ']':
			return s.end()
		case ',':
			first, err = s.readByte()
			if err != nil {
				return privacyPortableSourceSyntaxError(err)
			}
		default:
			return identity.ErrInvalidPrivacyExportFragment
		}
	}
}

func (s *privacyPortableSourceScanner) object() ([]byte, error) {
	row := make([]byte, 1, 256)
	row[0] = '{'
	depth := 1
	inString, escaped := false, false
	for depth > 0 {
		if len(row) == privacyPortableSourceMaximumRowBytes {
			return nil, identity.ErrInvalidPrivacyExportFragment
		}
		next, err := s.readByte()
		if err != nil {
			return nil, privacyPortableSourceSyntaxError(err)
		}
		if len(row) == cap(row) {
			capacity := min(2*cap(row), privacyPortableSourceMaximumRowBytes)
			grown := make([]byte, len(row), capacity)
			copy(grown, row)
			row = grown
		}
		row = append(row, next)
		if inString {
			switch {
			case escaped:
				escaped = false
			case next == '\\':
				escaped = true
			case next == '"':
				inString = false
			}
			continue
		}
		switch next {
		case '"':
			inString = true
		case '{':
			depth++
		case '}':
			depth--
		case ' ', '\t', '\r', '\n':
			return nil, identity.ErrInvalidPrivacyExportFragment
		}
	}
	if !utf8.Valid(row) || !json.Valid(row) {
		return nil, identity.ErrInvalidPrivacyExportFragment
	}
	return row, nil
}

func (s *privacyPortableSourceScanner) end() error {
	_, err := s.readByte()
	if err == io.EOF {
		return nil
	}
	if err != nil {
		return err
	}
	return identity.ErrInvalidPrivacyExportFragment
}

func (s *privacyPortableSourceScanner) readByte() (byte, error) {
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	next, err := s.source.ReadByte()
	if contextErr := s.ctx.Err(); contextErr != nil {
		return 0, contextErr
	}
	if err != nil && err != io.EOF {
		return 0, identity.UnavailableError{}
	}
	return next, err
}

func privacyPortableSourceSyntaxError(err error) error {
	if err == io.EOF {
		return identity.ErrInvalidPrivacyExportFragment
	}
	return err
}
