package postgres

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

type privacyDownloadFaultReader struct{ read, close error }

func (r privacyDownloadFaultReader) Read(dst []byte) (int, error) {
	return copy(dst, "ciphertext"), r.read
}

func (r privacyDownloadFaultReader) Close() error { return r.close }

func TestPrivacyDownloadCiphertextErrorsDoNotRevealTheObjectLocator(t *testing.T) {
	const privateName = "object-private-ciphertext-key"
	for _, variant := range []struct {
		name string
		err  error
		want error
	}{
		{name: "EOF", err: io.EOF, want: io.EOF},
		{name: "private error", err: &fs.PathError{Op: "read", Path: privateName, Err: fs.ErrClosed}, want: session.ErrUnavailable},
		{name: "cancelled", err: &fs.PathError{Op: "read", Path: privateName, Err: context.Canceled}, want: identity.CancelledError{}},
		{name: "timed out", err: &fs.PathError{Op: "read", Path: privateName, Err: context.DeadlineExceeded}, want: identity.DeadlineExceededError{}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			storage := privacyDownloadFaultReader{read: variant.err, close: variant.err}
			result := privacyDownloadCiphertext{reader: storage, closer: storage}
			buf := make([]byte, 10)
			n, readErr := result.Read(buf)
			if n != len(buf) || string(buf) != "ciphertext" || !errors.Is(readErr, variant.want) || strings.Contains(readErr.Error(), privateName) {
				t.Fatalf("read did not preserve data and redact storage error: %v", readErr)
			}
			closeErr := result.Close()
			if !errors.Is(closeErr, variant.want) || strings.Contains(closeErr.Error(), privateName) {
				t.Fatalf("close exposed storage error: %v", closeErr)
			}
		})
	}
}
