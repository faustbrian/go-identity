package reference

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"testing"
)

func TestStageVerifiedPrivacyDownloadForResponseOutlivesPreparation(t *testing.T) {
	root, directory := privacyArchiveFileStoreTestRoot(t)
	fixture := newPrivacyArchiveCipherFixture(t)
	plaintext := privacyArchiveTestBytes(150001)
	expected := privacyArchiveExpected(plaintext)
	binding := privacyArchiveTestBinding(t)
	ciphertext := fixture.encrypt(t, plaintext, binding, expected)
	source := &privacyDownloadTestSource{Reader: bytes.NewReader(ciphertext)}
	source.beforeRead = func() { privacyDownloadAssertNoFiles(t, directory) }
	responseCtx, cancelResponse := context.WithCancel(t.Context())
	defer cancelResponse()
	prepareCtx, cancelPrepare := context.WithCancel(responseCtx)
	defer cancelPrepare()

	reader, err := stageVerifiedPrivacyDownloadForResponse(prepareCtx, responseCtx, root, fixture.cipher, source, binding, expected)
	if err != nil {
		t.Fatal("stage authenticated response plaintext:", err)
	}
	defer reader.Close()
	if source.closes != 1 || source.readBytes != len(ciphertext) {
		t.Fatal("staging returned before consuming and closing its entire owned source")
	}
	staged := reader.(*privacyDownloadPlaintext)
	info, err := staged.file.Stat()
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("response plaintext does not own a private spool:", err)
	}
	privacyDownloadAssertNoFiles(t, directory)

	cancelPrepare()
	recovered, err := io.ReadAll(reader)
	if err != nil || !bytes.Equal(recovered, plaintext) || privacyArchiveExpected(recovered) != expected {
		t.Fatal("ending preparation prevented the live response from reading exact authenticated plaintext:", err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal("close response plaintext:", err)
	}
	if _, err := staged.file.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatal("closing the response retained its private spool:", err)
	}
	if source.closes != 1 {
		t.Fatal("response cleanup closed its ciphertext source more than once")
	}
	privacyDownloadAssertNoFiles(t, directory)
}

func TestStageVerifiedPrivacyDownloadForResponseCancellationClosesReturnedReader(t *testing.T) {
	root, directory := privacyArchiveFileStoreTestRoot(t)
	fixture := newPrivacyArchiveCipherFixture(t)
	plaintext := privacyArchiveTestBytes(150001)
	expected := privacyArchiveExpected(plaintext)
	binding := privacyArchiveTestBinding(t)
	ciphertext := fixture.encrypt(t, plaintext, binding, expected)
	source := &privacyDownloadTestSource{Reader: bytes.NewReader(ciphertext)}
	source.beforeRead = func() { privacyDownloadAssertNoFiles(t, directory) }
	responseCtx, cancelResponse := context.WithCancel(t.Context())
	defer cancelResponse()
	prepareCtx, cancelPrepare := context.WithCancel(t.Context())
	defer cancelPrepare()

	reader, err := stageVerifiedPrivacyDownloadForResponse(prepareCtx, responseCtx, root, fixture.cipher, source, binding, expected)
	if err != nil {
		t.Fatal("stage authenticated response plaintext:", err)
	}
	defer reader.Close()
	staged := reader.(*privacyDownloadPlaintext)
	if source.closes != 1 || source.readBytes != len(ciphertext) {
		t.Fatal("staging returned before consuming and closing its entire owned source")
	}
	prefix := make([]byte, 31)
	if _, err := io.ReadFull(reader, prefix); err != nil || !bytes.Equal(prefix, plaintext[:len(prefix)]) {
		t.Fatal("live response could not read the authenticated plaintext prefix:", err)
	}

	cancelResponse()
	if n, err := reader.Read(make([]byte, 1)); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled response released additional plaintext:", n, err)
	}
	if _, err := staged.file.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatal("cancelled response retained its private spool:", err)
	}
	if n, err := reader.Read(make([]byte, 1)); n != 0 || !errors.Is(err, errPrivacyArchiveCipher) {
		t.Fatal("cancelled response reader remained usable after closing:", n, err)
	}
	if source.closes != 1 {
		t.Fatal("response cancellation closed its ciphertext source more than once")
	}
	privacyDownloadAssertNoFiles(t, directory)
}

func TestStageVerifiedPrivacyDownloadForResponseRejectsAlreadyCancelledResponse(t *testing.T) {
	root, directory := privacyArchiveFileStoreTestRoot(t)
	fixture := newPrivacyArchiveCipherFixture(t)
	plaintext := privacyArchiveTestBytes(150001)
	expected := privacyArchiveExpected(plaintext)
	binding := privacyArchiveTestBinding(t)
	source := &privacyDownloadTestSource{Reader: bytes.NewReader(fixture.encrypt(t, plaintext, binding, expected))}
	source.beforeRead = func() { privacyDownloadAssertNoFiles(t, directory) }
	responseCtx, cancelResponse := context.WithCancel(t.Context())
	cancelResponse()

	reader, err := stageVerifiedPrivacyDownloadForResponse(t.Context(), responseCtx, root, fixture.cipher, source, binding, expected)
	if reader != nil || !errors.Is(err, context.Canceled) {
		if reader != nil {
			_ = reader.Close()
		}
		t.Fatal("already cancelled response received a body or lost cancellation:", err)
	}
	if source.closes != 1 {
		t.Fatal("already cancelled response did not close its owned ciphertext source exactly once")
	}
	privacyDownloadAssertNoFiles(t, directory)
}
