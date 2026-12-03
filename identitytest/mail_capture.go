package identitytest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// These are the existing Reference localMailbox and external driver bounds
// (reference/cmd/identity-baseline/mailbox.go), not another message store.
const (
	maximumCapturedMailEntries = 1024
	maximumCapturedMailBytes   = 8192
	maximumVerificationWait    = 5 * time.Second
	verificationPollInterval   = 100 * time.Millisecond
)

// VerificationMailCapture reads the existing private Reference file mailbox.
// It never sends mail, creates a mailbox, deletes files, or consumes a token on
// the server. Copies share one test lifetime; the zero value is invalid.
// Concurrent waits are safe, including waits for distinct exact recipients.
type VerificationMailCapture struct{ state *verificationMailState }

type verificationMailState struct {
	root   *os.Root
	done   chan struct{}
	closed sync.Once
}

// NewVerificationMailCapture adopts a caller-owned, task-only private mailbox
// directory. The caller must not supply a shared runtime's mailbox or permit
// other writers except its selected Reference runtime. Only a private directory,
// not a symlink, is accepted; the opened directory identity is checked before
// adoption. The helper is unavailable outside tests. Cleanup closes its handle
// and invalidates waits and results, but leaves caller-owned mail untouched.
func NewVerificationMailCapture(owner testing.TB, directory string) (VerificationMailCapture, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return VerificationMailCapture{}, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	before, err := os.Lstat(directory)
	if err != nil || !privateMailDirectory(before) {
		return VerificationMailCapture{}, identity.InvalidInputError{Field: "mailbox"}
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return VerificationMailCapture{}, identity.UnavailableError{}
	}
	state := &verificationMailState{root: root, done: make(chan struct{})}
	owner.Cleanup(state.close)
	opened, err := root.Stat(".")
	if err != nil || !privateMailDirectory(opened) || !os.SameFile(before, opened) {
		state.close()
		return VerificationMailCapture{}, identity.UnavailableError{}
	}
	return VerificationMailCapture{state: state}, nil
}

func (s *verificationMailState) close() {
	s.closed.Do(func() {
		close(s.done)
		_ = s.root.Close()
	})
}

// VerificationMailRequest selects a byte-exact recipient and the canonical
// absolute HTTPS verification endpoint, including its exact host and port.
// CallbackURL is the delivered link's origin/path, without query or fragment;
// it is not the application's post-confirmation redirect (for example /confirm).
type VerificationMailRequest struct {
	Recipient   string
	CallbackURL string
}

// Format keeps recipient and callback custody out of diagnostics.
func (VerificationMailRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.VerificationMailRequest([REDACTED])")
}

// CapturedVerification holds a single current captured credential. Formatting
// is always redacted. Token is its only credential accessor; do not log its
// return value. Copies share the capture's cleanup lifetime, not server state.
type CapturedVerification struct {
	state      *verificationMailState
	token      string
	validUntil time.Time
}

// Token returns the captured token only while its capture is open and the
// delivered validity has not elapsed. The caller owns custody of the returned
// string and confirmation through the normal public endpoint. Capture does not
// establish server acceptance or one-time consumption.
func (v CapturedVerification) Token() (string, error) {
	if v.state == nil || v.token == "" {
		return "", identity.InvalidInputError{Field: "verification"}
	}
	select {
	case <-v.state.done:
		return "", identity.ConflictError{}
	default:
	}
	if !v.validUntil.After(time.Now()) {
		return "", identity.ConflictError{}
	}
	return v.token, nil
}

// Format redacts all formatting verbs, including detailed value and pointer
// formatting. Neither mailbox paths, recipients nor credentials are diagnostic.
func (VerificationMailCapture) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.VerificationMailCapture([REDACTED])")
}

// Format redacts the captured credential for every formatting verb.
func (CapturedVerification) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.CapturedVerification([REDACTED])")
}

// Wait polls for at most five seconds or the earlier caller deadline. It
// ignores wrong-recipient and expired deliveries, rejects malformed/unsafe mail
// and multiple current exact-recipient candidates, and returns a zero result on
// failure. Only the canonical expected endpoint with exactly one nonempty token
// query parameter is accepted; recognized native baseline sign-in code mail is
// ignored. No mail or server state is changed. Cancellation
// retains errors.Is compatibility without reflecting caller-controlled causes.
func (c VerificationMailCapture) Wait(ctx context.Context, req VerificationMailRequest) (CapturedVerification, error) {
	if !testing.Testing() || ctx == nil || c.state == nil {
		return CapturedVerification{}, identity.InvalidInputError{Field: "capture"}
	}
	callback, err := canonicalVerificationCallback(req.CallbackURL)
	if err != nil || req.Recipient == "" || len(req.Recipient) > maximumCapturedMailBytes {
		return CapturedVerification{}, identity.InvalidInputError{Field: "verification"}
	}
	bounded, cancel := context.WithTimeout(ctx, maximumVerificationWait)
	defer cancel()
	ticker := time.NewTicker(verificationPollInterval)
	defer ticker.Stop()
	for {
		if err := c.state.check(bounded); err != nil {
			return CapturedVerification{}, err
		}
		candidate, err := c.state.scan(bounded, req.Recipient, callback)
		if err != nil {
			return CapturedVerification{}, err
		}
		if candidate.token != "" {
			if err := c.state.check(bounded); err != nil {
				return CapturedVerification{}, err
			}
			if _, err := candidate.Token(); err != nil {
				return CapturedVerification{}, err
			}
			return candidate, nil
		}
		select {
		case <-bounded.Done():
			return CapturedVerification{}, bounded.Err()
		case <-c.state.done:
			return CapturedVerification{}, identity.ConflictError{}
		case <-ticker.C:
		}
	}
}

func (s *verificationMailState) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-s.done:
		return identity.ConflictError{}
	default:
		return nil
	}
}

func (s *verificationMailState) scan(ctx context.Context, recipient string, callback *url.URL) (CapturedVerification, error) {
	var candidate CapturedVerification
	err := s.scanMessages(ctx, recipient, func(message capturedMailMessage) error {
		if baselineSigninCode(message) {
			return nil
		}
		token, err := verificationToken(message.Body, callback)
		if err != nil || candidate.token != "" {
			return identity.ConflictError{}
		}
		candidate = CapturedVerification{state: s, token: token, validUntil: message.ValidUntil}
		return nil
	})
	if err != nil {
		return CapturedVerification{}, err
	}
	return candidate, nil
}

type capturedMailMessage struct {
	Recipient  string    `json:"recipient"`
	Subject    string    `json:"subject"`
	Body       string    `json:"body"`
	ValidUntil time.Time `json:"validUntil"`
}

func (s *verificationMailState) scanMessages(ctx context.Context, recipient string, visit func(capturedMailMessage) error) error {
	directory, err := s.root.Open(".")
	if err != nil {
		return identity.UnavailableError{}
	}
	info, statErr := directory.Stat()
	entries, readErr := directory.ReadDir(maximumCapturedMailEntries + 1)
	closeErr := directory.Close()
	if statErr != nil || !privateMailDirectory(info) || (readErr != nil && readErr != io.EOF) || closeErr != nil || len(entries) > maximumCapturedMailEntries {
		return identity.UnavailableError{}
	}
	for _, entry := range entries {
		if err := s.check(ctx); err != nil {
			return err
		}
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		data, err := readCapturedMail(s.root, entry.Name())
		var message capturedMailMessage
		if err != nil || json.Unmarshal(data, &message) != nil {
			return identity.UnavailableError{}
		}
		if message.Recipient != recipient || !message.ValidUntil.After(time.Now()) {
			continue
		}
		if err := visit(message); err != nil {
			return err
		}
	}
	return nil
}

func privateMailDirectory(info os.FileInfo) bool {
	return info != nil && info.IsDir() && info.Mode().Perm()&0077 == 0
}

func readCapturedMail(root *os.Root, name string) ([]byte, error) {
	before, err := root.Lstat(name)
	if err != nil || !privateMailFile(before) {
		return nil, identity.UnavailableError{}
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !privateMailFile(opened) || !os.SameFile(before, opened) {
		return nil, identity.UnavailableError{}
	}
	data, err := io.ReadAll(io.LimitReader(file, maximumCapturedMailBytes+1))
	after, statErr := file.Stat()
	closeErr := file.Close()
	if err != nil || statErr != nil || !privateMailFile(after) || after.Size() != opened.Size() || !after.ModTime().Equal(opened.ModTime()) || closeErr != nil || len(data) < 1 || len(data) > maximumCapturedMailBytes {
		return nil, identity.UnavailableError{}
	}
	return data, nil
}

func privateMailFile(info os.FileInfo) bool {
	return info != nil && info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0 && info.Size() >= 1 && info.Size() <= maximumCapturedMailBytes
}

func canonicalVerificationCallback(text string) (*url.URL, error) {
	if text == "" || len(text) > 4096 {
		return nil, identity.InvalidInputError{Field: "callback"}
	}
	u, err := url.Parse(text)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "callback"}
	}
	if u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Opaque != "" {
		return nil, identity.InvalidInputError{Field: "callback"}
	}
	if u.Host != strings.ToLower(u.Host) || strings.HasSuffix(u.Hostname(), ".") {
		return nil, identity.InvalidInputError{Field: "callback"}
	}
	if u.RawQuery != "" || u.ForceQuery || strings.Contains(text, "#") {
		return nil, identity.InvalidInputError{Field: "callback"}
	}
	if u.RawPath != "" || !strings.HasPrefix(u.Path, "/") || path.Clean(u.Path) != u.Path || u.String() != text {
		return nil, identity.InvalidInputError{Field: "callback"}
	}
	if port := u.Port(); port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 || strconv.Itoa(value) != port {
			return nil, identity.InvalidInputError{Field: "callback"}
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return nil, identity.InvalidInputError{Field: "callback"}
	}
	return u, nil
}

func verificationToken(body string, callback *url.URL) (string, error) {
	if len(body) > 4096 {
		return "", identity.ConflictError{}
	}
	link, err := url.Parse(body)
	if err != nil {
		return "", identity.ConflictError{}
	}
	if link.Scheme != callback.Scheme || link.Host != callback.Host || link.Path != callback.Path {
		return "", identity.ConflictError{}
	}
	if link.User != nil || link.Opaque != "" || link.RawPath != "" || strings.Contains(body, "#") || link.String() != body {
		return "", identity.ConflictError{}
	}
	query, err := url.ParseQuery(link.RawQuery)
	tokens := query["token"]
	if err != nil || len(query) != 1 || len(tokens) != 1 || tokens[0] == "" || len(tokens[0]) > 4096 || query.Encode() != link.RawQuery {
		return "", identity.ConflictError{}
	}
	return tokens[0], nil
}
