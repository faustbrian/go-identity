package identity

import (
	"context"
	"io"
	"iter"
)

// WritePrivacyExportPortableFragmentsV1 renders the exact original fragment
// streams. Supply one reader per snapshot contributor, in snapshot order;
// only a proven not-applicable fragment has a nil reader. The caller owns and
// must close the readers. The caller must bound their I/O and unblock them on
// cancellation. Rows use the existing V1 contributor schemas. The renderer
// retains at most one bounded lookahead row per contributor and verifies the
// original bytes against the exact captured lengths and digests before success.
// Output is provisional until success; use private staging, not a response.
func WritePrivacyExportPortableFragmentsV1(ctx context.Context, sink io.Writer, spec PrivacyExportPortableSpecV1, sources []io.Reader) (PrivacyExportPortableArchiveV1, error) {
	if len(sources) != 23 || len(sources) != len(spec.Fragments) {
		return PrivacyExportPortableArchiveV1{}, ErrInvalidPrivacyExportPortableArchive
	}
	for i, fragment := range spec.Fragments {
		if (sources[i] != nil) != (fragment.Classification == PrivacyExportFragmentData) {
			return PrivacyExportPortableArchiveV1{}, ErrInvalidPrivacyExportPortableArchive
		}
	}
	return WritePrivacyExportPortableV1(ctx, sink, spec, mergePrivacyPortableFragments(ctx, spec.Fragments, sources))
}

type privacyPortableFragmentCursor struct {
	fragment PrivacyExportFragmentV1
	next     func() ([]byte, error, bool)
	stop     func()
	row      PrivacyExportPortableRowV1
	section  int
}

func mergePrivacyPortableFragments(ctx context.Context, fragments []PrivacyExportFragmentV1, sources []io.Reader) iter.Seq2[PrivacyExportPortableRowV1, error] {
	return func(yield func(PrivacyExportPortableRowV1, error) bool) {
		cursors := make([]privacyPortableFragmentCursor, 0, len(fragments))
		defer func() {
			for i := range cursors {
				cursors[i].stop()
			}
		}()
		for i, src := range sources {
			if src == nil {
				continue
			}
			fragment := fragments[i]
			// WritePrivacyExportPortableV1 validates the declared length and
			// total budget before invoking this iterator. One extra byte is
			// needed to tell exact EOF from a too-long source.
			source := io.LimitReader(src, int64(fragment.ContentLength)+1)
			next, stop := iter.Pull2(readPrivacyPortableSourceRows(ctx, source, fragment.ContributorID == "identity/i18n"))
			cursors = append(cursors, privacyPortableFragmentCursor{fragment: fragment, next: next, stop: stop})
			if err := cursors[len(cursors)-1].advance(); err != nil {
				yield(PrivacyExportPortableRowV1{}, err)
				return
			}
		}
		for {
			first := firstPrivacyPortableCursor(cursors)
			if first == nil || !yield(first.row, nil) {
				return
			}
			if err := first.advance(); err != nil {
				yield(PrivacyExportPortableRowV1{}, err)
				return
			}
		}
	}
}

// Ties remain in snapshot contributor order. The existing renderer checks
// strict order, including decreasing sections or duplicate opaque IDs within
// an individual source; this merge never sorts an individual fragment.
func firstPrivacyPortableCursor(cursors []privacyPortableFragmentCursor) *privacyPortableFragmentCursor {
	var first *privacyPortableFragmentCursor
	for i := range cursors {
		cursor := &cursors[i]
		if cursor.row.JSON != nil && (first == nil || cursor.section < first.section) {
			first = cursor
		}
	}
	return first
}

func (c *privacyPortableFragmentCursor) advance() error {
	data, err, more := c.next()
	c.row = PrivacyExportPortableRowV1{}
	if err != nil || !more {
		return err
	}
	row := PrivacyExportPortableRowV1{ContributorID: c.fragment.ContributorID, JSON: data}
	section := -1
	for i, category := range privacyPortableCategories {
		row.Category = category
		if _, _, ok := projectPrivacyPortableRow(row, c.fragment.SubjectID, c.fragment.RequestedCheckpoint.Position); !ok {
			continue
		}
		if section >= 0 {
			return ErrInvalidPrivacyExportPortableArchive
		}
		section = i
	}
	if section < 0 {
		return ErrInvalidPrivacyExportPortableArchive
	}
	row.Category = privacyPortableCategories[section]
	c.row, c.section = row, section
	return nil
}
