// Package auditcustody retains bounded native audit batches until their original sink acknowledges them.
package auditcustody

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/faustbrian/go-audit"
)

var errPrivateDirectory = errors.New("audit custody: private directory unavailable or invalid")

const auditCustodyBatchBytes = 2*16384 + 3

// ErrRetentionUnconfirmed means local preparation did not acknowledge a
// durable copy. No primary write was started, and an empty pending list later
// cannot prove that the original event was recovered.
var ErrRetentionUnconfirmed = errors.New("audit custody: retention unconfirmed")

// Custody retains the exact native audit records before the primary
// append may become uncertain. It creates no event IDs, permission, command
// journal or alternate acknowledgement: only the borrowed native sink decides
// primary persistence. Private filesystem custody survives process restart.
// The semaphore protects bounded filesystem publication, never network IO.
type Custody struct {
	root          *os.Root
	primary       audit.Sink
	privacy       audit.Redactor
	available     chan struct{}
	syncDirectory func(*os.Root) error
	claimMu       sync.Mutex
	claimed       map[string]struct{}
}

// Open selects one private child directory beneath directory. The caller owns
// the returned custody and its Close; the primary sink remains borrowed.
// Profiles are single path segments, so distinct operations cannot share
// pending batches accidentally. The supplied native redactor owns re-entry
// policy; recovery accepts only bytes unchanged by that policy.
func Open(directory, profile string, primary audit.Sink, privacy audit.Redactor) (*Custody, error) {
	if primary == nil || privacy == nil || profile == "" || profile == "." || profile == ".." || strings.ContainsAny(profile, "/\\\x00") {
		return nil, audit.ErrInvalidArgument
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errPrivateDirectory
	}
	parent, err := os.OpenRoot(directory)
	if err != nil {
		return nil, errPrivateDirectory
	}
	defer parent.Close()
	if err := parent.Mkdir(profile, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, errPrivateDirectory
	}
	info, err = parent.Lstat(profile)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 || syncRootDirectory(parent) != nil {
		return nil, errPrivateDirectory
	}
	root, err := parent.OpenRoot(profile)
	if err != nil {
		return nil, errPrivateDirectory
	}
	return &Custody{root: root, primary: primary, privacy: privacy, available: make(chan struct{}, 1), syncDirectory: syncRootDirectory}, nil
}

// Close releases the selected filesystem root, not the borrowed primary sink.
func (a *Custody) Close() error {
	if a == nil || a.root == nil {
		return nil
	}
	return a.root.Close()
}

// Append retains the original event before calling the native sink. Only a
// matching native accepted or duplicate acknowledgement reports success.
func (a *Custody) Append(ctx context.Context, record audit.Record) (audit.AppendResult, error) {
	result, err := a.AppendBatch(ctx, []audit.Record{record})
	if err != nil {
		return audit.AppendResult{}, err
	}
	return result.Results[0], nil
}

// AppendBatch retains one or two original redacted events atomically as a
// batch before native append. Unknown outcomes keep the original bytes and IDs.
func (a *Custody) AppendBatch(ctx context.Context, records []audit.Record) (audit.BatchResult, error) {
	if a == nil || a.primary == nil {
		return audit.BatchResult{}, audit.NewAppendError(audit.AppendRejected, audit.ErrInvalidArgument)
	}
	return a.appendBatch(ctx, records, false, a.primary.AppendBatch)
}

// AppendPaired retains only the original redacted event, then submits it with
// a distinct durable effect. Reconcile can retry the event, never the paired effect.
func (a *Custody) AppendPaired(ctx context.Context, record audit.Record, commit func(context.Context, audit.Record) (audit.AppendResult, error)) (audit.AppendResult, error) {
	if commit == nil {
		return audit.AppendResult{}, audit.NewAppendError(audit.AppendRejected, audit.ErrInvalidArgument)
	}
	result, err := a.appendBatch(ctx, []audit.Record{record}, true, func(ctx context.Context, records []audit.Record) (audit.BatchResult, error) {
		ack, err := commit(ctx, records[0])
		if err != nil {
			return audit.BatchResult{}, err
		}
		return audit.BatchResult{Results: []audit.AppendResult{ack}}, nil
	})
	if err != nil {
		return audit.AppendResult{}, err
	}
	return result.Results[0], nil
}

func (a *Custody) appendBatch(ctx context.Context, records []audit.Record, paired bool, commit func(context.Context, []audit.Record) (audit.BatchResult, error)) (audit.BatchResult, error) {
	if ctx == nil || a == nil || a.root == nil || a.primary == nil || len(records) < 1 || len(records) > 2 {
		return audit.BatchResult{}, audit.NewAppendError(audit.AppendRejected, audit.ErrInvalidArgument)
	}
	wire := make([]json.RawMessage, len(records))
	for i, record := range records {
		raw, err := audit.CanonicalJSON(record)
		if err != nil || record.ID() == "" || !record.RedactionApplied() || len(raw) > 16384 {
			return audit.BatchResult{}, audit.NewAppendError(audit.AppendRejected, audit.ErrInvalidArgument)
		}
		parsed, err := audit.ParseCanonicalJSON(raw, audit.DefaultLimits())
		if err != nil || parsed.ID() != record.ID() {
			return audit.BatchResult{}, audit.NewAppendError(audit.AppendRejected, audit.ErrInvalidArgument)
		}
		wire[i] = raw
	}
	raw, err := json.Marshal(wire)
	if err != nil || len(raw) > auditCustodyBatchBytes {
		return audit.BatchResult{}, audit.NewAppendError(audit.AppendRejected, audit.ErrBatchTooLarge)
	}
	name := auditCustodyName(raw)
	if paired {
		release := a.claim(name)
		if release == nil {
			return audit.BatchResult{}, audit.NewAppendError(audit.AppendRejected, audit.ErrBackpressure)
		}
		defer release()
	}
	if err := a.retain(ctx, name, raw); err != nil {
		// No primary append has occurred, even if local publication is uncertain.
		return audit.BatchResult{}, audit.NewAppendError(audit.AppendRejected, errors.Join(err, ErrRetentionUnconfirmed))
	}
	result, err := commit(ctx, records)
	if err != nil {
		return result, err
	}
	if !auditCustodyAcknowledged(result, records) {
		return audit.BatchResult{}, audit.NewAppendError(audit.AppendUnknown, audit.ErrSinkProtocol)
	}
	// Primary persistence is known; failed local cleanup cannot make those
	// records disappear. A remaining copy reconciles as a native duplicate.
	if err := a.root.Remove(name); err == nil {
		_ = a.syncDirectory(a.root)
	}
	return result, nil
}

// claim coordinates a paired append and recovery for one exact batch. An
// audit-only recovery must not win its first commit while a pair is in flight.
func (a *Custody) claim(name string) func() {
	a.claimMu.Lock()
	defer a.claimMu.Unlock()
	if _, active := a.claimed[name]; active {
		return nil
	}
	if a.claimed == nil {
		a.claimed = make(map[string]struct{})
	}
	a.claimed[name] = struct{}{}
	return func() {
		a.claimMu.Lock()
		delete(a.claimed, name)
		a.claimMu.Unlock()
	}
}

func auditCustodyAcknowledged(result audit.BatchResult, records []audit.Record) bool {
	if len(result.Results) != len(records) {
		return false
	}
	for i, item := range result.Results {
		if item.RecordID != records[i].ID() || (item.Status != audit.AppendAccepted && item.Status != audit.AppendDuplicate) {
			return false
		}
	}
	return true
}

func auditCustodyName(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]) + ".json"
}

func (a *Custody) read(name string) ([]byte, error) {
	before, err := a.root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Mode().Perm()&0077 != 0 || before.Size() < 1 || before.Size() > auditCustodyBatchBytes {
		return nil, errPrivateDirectory
	}
	file, err := a.root.Open(name)
	if err != nil {
		return nil, errPrivateDirectory
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, errPrivateDirectory
	}
	raw, err := io.ReadAll(io.LimitReader(file, auditCustodyBatchBytes+1))
	if err != nil || len(raw) > auditCustodyBatchBytes {
		return nil, errPrivateDirectory
	}
	return raw, nil
}

func (a *Custody) retain(ctx context.Context, name string, raw []byte) error {
	select {
	case a.available <- struct{}{}:
		defer func() { <-a.available }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if existing, err := a.read(name); err == nil {
		if !bytes.Equal(existing, raw) {
			return audit.ErrDuplicateConflict
		}
		return a.syncDirectory(a.root)
	} else if !errors.Is(err, os.ErrNotExist) {
		return errPrivateDirectory
	}
	entries, err := a.retainedEntries(ctx)
	if err != nil {
		return err
	}
	if len(entries) >= 256 {
		return audit.ErrBackpressure
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return errPrivateDirectory
	}
	temporary := ".pending-" + hex.EncodeToString(random[:])
	file, err := a.root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errPrivateDirectory
	}
	defer a.root.Remove(temporary)
	_, writeErr := file.Write(raw)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		return errPrivateDirectory
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := a.root.Link(temporary, name); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return errPrivateDirectory
		}
		existing, readErr := a.read(name)
		if readErr != nil || !bytes.Equal(existing, raw) {
			return audit.ErrDuplicateConflict
		}
	}
	return a.syncDirectory(a.root)
}

// Caller holds the filesystem gate. A staging name cannot be the sole custody
// of a primary side effect: Link and directory acknowledgement precede append.
// Remove only exact private staging names, not complete retained record files.
func (a *Custody) retainedEntries(ctx context.Context) ([]os.DirEntry, error) {
	directory, err := a.root.Open(".")
	if err != nil {
		return nil, errPrivateDirectory
	}
	entries, readErr := directory.ReadDir(258)
	closeErr := directory.Close()
	// One interrupted publication can leave the 256th retained batch plus its
	// staging alias. Read one extra entry to reject states above that bound.
	if (readErr != nil && readErr != io.EOF) || closeErr != nil || len(entries) > 257 {
		return nil, audit.ErrBackpressure
	}
	retained := make([]os.DirEntry, 0, len(entries))
	cleaned := false
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := entry.Name()
		if !strings.HasPrefix(name, ".pending-") {
			retained = append(retained, entry)
			continue
		}
		suffix := strings.TrimPrefix(name, ".pending-")
		decoded, err := hex.DecodeString(suffix)
		info, statErr := a.root.Lstat(name)
		if err != nil || len(decoded) != 16 || hex.EncodeToString(decoded) != suffix || statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > auditCustodyBatchBytes {
			return nil, errPrivateDirectory
		}
		if err := a.root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, errPrivateDirectory
		}
		cleaned = true
	}
	if len(retained) > 256 {
		return nil, audit.ErrBackpressure
	}
	if cleaned && a.syncDirectory(a.root) != nil {
		return nil, errPrivateDirectory
	}
	return retained, nil
}

// Reconcile resubmits at most 256 retained batches through the existing native
// append protocol. It never generates events or changes their identity.
func (a *Custody) Reconcile(ctx context.Context) error {
	if ctx == nil || a == nil || a.root == nil {
		return audit.ErrInvalidArgument
	}
	// Serialize only local staging cleanup; release before native append IO.
	select {
	case a.available <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	entries, err := a.retainedEntries(ctx)
	<-a.available
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := a.reconcileEntry(ctx, entry.Name()); err != nil {
			return err
		}
	}
	return nil
}

func (a *Custody) reconcileEntry(ctx context.Context, name string) error {
	release := a.claim(name)
	if release == nil {
		return nil
	}
	defer release()
	raw, err := a.read(name)
	if err != nil || name != auditCustodyName(raw) {
		return errPrivateDirectory
	}
	var encoded []json.RawMessage
	if json.Unmarshal(raw, &encoded) != nil || len(encoded) < 1 || len(encoded) > 2 {
		return errPrivateDirectory
	}
	records := make([]audit.Record, len(encoded))
	for i, item := range encoded {
		records[i], err = audit.ParseCanonicalJSON(item, audit.DefaultLimits())
		if err != nil {
			return errPrivateDirectory
		}
		records[i], err = a.privacy.Redact(ctx, records[i])
		if err != nil {
			return errPrivateDirectory
		}
		canonical, err := audit.CanonicalJSON(records[i])
		if err != nil || !bytes.Equal(item, canonical) {
			// Recovery never repairs content or replaces original record IDs.
			return errPrivateDirectory
		}
	}
	_, err = a.AppendBatch(ctx, records)
	return err
}

// Pending counts retained batches (not events), bounded to the same 256-batch
// custody capacity. It performs only local filesystem work and never contacts
// the primary sink. Interrupted staging aliases are cleaned under the same gate
// as append publication and reconciliation; retained batches are never removed.
func (a *Custody) Pending(ctx context.Context) (int, error) {
	if ctx == nil || a == nil || a.root == nil {
		return 0, audit.ErrInvalidArgument
	}
	select {
	case a.available <- struct{}{}:
		defer func() { <-a.available }()
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	entries, err := a.retainedEntries(ctx)
	if err != nil {
		return 0, err
	}
	return len(entries), nil
}

func syncRootDirectory(root *os.Root) error {
	file, err := root.Open(".")
	if err != nil {
		return err
	}
	syncErr := file.Sync()
	closeErr := file.Close()
	return errors.Join(syncErr, closeErr)
}
