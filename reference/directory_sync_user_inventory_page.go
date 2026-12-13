package reference

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	scim "github.com/faustbrian/go-scim"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// ObserveInventoryDriftPage begins a bounded native User inventory preview.
// The graph must explicitly select validated User-preview history and its
// separate inventory inspection permission. The native source, generation,
// checkpoint, classification, budget and original deadlines remain unchanged.
// It adds no Apply, HTTP route, second source authority or generation advancement.
func (s *DirectoryUserApplyService) ObserveInventoryDriftPage(ctx context.Context, request ssopg.DirectoryUserInventoryDriftRequest) (ssopg.DirectoryUserInventoryDriftPage, error) {
	bounded, done, err := s.enterInventoryDriftPage(ctx)
	if err != nil {
		return ssopg.DirectoryUserInventoryDriftPage{}, err
	}
	defer done()
	page, err := s.executor.ObserveInventoryDriftPage(bounded, request)
	if err != nil {
		return ssopg.DirectoryUserInventoryDriftPage{}, err
	}
	if err := directoryUserInventoryPagePublication(bounded, s.state); err != nil {
		return ssopg.DirectoryUserInventoryDriftPage{}, err
	}
	return page, nil
}

// ContinueInventoryDriftPage continues this exact native owner's in-process
// preview under the original initialized graph and tenant. Foreign cursors,
// changed authority and expired original custody return no page or successor.
// It does not refresh source authority or consume the read-only cursor.
func (s *DirectoryUserApplyService) ContinueInventoryDriftPage(ctx context.Context, cursor ssopg.DirectoryUserInventoryDriftPageCursor, budget scim.SnapshotBudget) (ssopg.DirectoryUserInventoryDriftPage, error) {
	bounded, done, err := s.enterInventoryDriftPage(ctx)
	if err != nil {
		return ssopg.DirectoryUserInventoryDriftPage{}, err
	}
	defer done()
	page, err := s.executor.ContinueInventoryDriftPage(bounded, cursor, budget)
	if err != nil {
		return ssopg.DirectoryUserInventoryDriftPage{}, err
	}
	if err := directoryUserInventoryPagePublication(bounded, s.state); err != nil {
		return ssopg.DirectoryUserInventoryDriftPage{}, err
	}
	return page, nil
}

// DirectoryUserInventoryDriftPageCustody is an explicitly selected read-only
// native retention handle. Copies share the exact initialized graph, tenant,
// User executor and existing configured envelope owner. Every operation must
// re-enter that original graph's lifetime; recreating a graph does not revive
// an old handle. Retained native bytes may instead be supplied to a separately
// initialized identical selection while their original authority remains valid.
// It owns no source authority, worker, storage, Apply or shutdown operation.
type DirectoryUserInventoryDriftPageCustody struct {
	service DirectoryUserApplyService
	native  *ssopg.DirectoryUserInventoryDriftPageCustody
}

// RetainInventoryDriftPages explicitly selects native encrypted User-preview
// retention using this initialized graph's existing envelope and key reference.
// No credentials, source configuration, permission or envelope keys may be
// supplied by the caller. Selection performs no I/O or authority observation.
func (s *DirectoryUserApplyService) RetainInventoryDriftPages(ctx context.Context) (*DirectoryUserInventoryDriftPageCustody, error) {
	bounded, done, err := s.enterInventoryDriftPage(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	directory := s.state.features.directorySync
	if directory == nil || directory.users == nil || directory.users.executor != s.executor {
		return nil, identity.UnavailableError{}
	}
	provider := directory.provider
	native, err := ssopg.NewDirectoryUserInventoryDriftPageCustody(s.executor, provider.Envelope, provider.KeyReference)
	if err != nil {
		return nil, err
	}
	if err := directoryUserInventoryPagePublication(bounded, s.state); err != nil {
		return nil, err
	}
	return &DirectoryUserInventoryDriftPageCustody{service: *s, native: native}, nil
}

// SealCursor explicitly exports authenticated native server-internal bytes
// for a cursor from the same User executor. The caller owns those bytes and
// may retain them across graph/process restarts; they are not a client token,
// permission or checkpoint. Original native scope, epoch and deadlines remain
// unchanged. Missing, foreign, closed or expired custody exports no bytes.
func (s *DirectoryUserInventoryDriftPageCustody) SealCursor(ctx context.Context, cursor ssopg.DirectoryUserInventoryDriftPageCursor) ([]byte, error) {
	if s == nil || s.native == nil {
		return nil, identity.InvalidInputError{Field: "reference_directory_user_inventory_page_custody"}
	}
	bounded, done, err := s.service.enterInventoryDriftPage(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	wire, err := s.native.SealCursor(bounded, cursor)
	if err == nil {
		err = directoryUserInventoryPagePublication(bounded, s.service.state)
	}
	if err != nil {
		clear(wire)
		return nil, err
	}
	return wire, nil
}

// Continue forwards only explicitly retained native custody through this
// selected graph's initialized tenant/lifetime gate. The native owner rechecks
// original/current source and SSO authority; Reference never reconstructs an
// observation or accepts a fresh admission. Errors and lifetime closure expose
// no page or successor. Retrying consumes nothing and cannot extend deadlines.
func (s *DirectoryUserInventoryDriftPageCustody) Continue(ctx context.Context, retained []byte, budget scim.SnapshotBudget) (ssopg.DirectoryUserInventoryDriftPage, error) {
	if s == nil || s.native == nil {
		return ssopg.DirectoryUserInventoryDriftPage{}, identity.InvalidInputError{Field: "reference_directory_user_inventory_page_custody"}
	}
	bounded, done, err := s.service.enterInventoryDriftPage(ctx)
	if err != nil {
		return ssopg.DirectoryUserInventoryDriftPage{}, err
	}
	defer done()
	page, err := s.native.Continue(bounded, retained, budget)
	if err != nil {
		return ssopg.DirectoryUserInventoryDriftPage{}, err
	}
	if err := directoryUserInventoryPagePublication(bounded, s.service.state); err != nil {
		return ssopg.DirectoryUserInventoryDriftPage{}, err
	}
	return page, nil
}

func (s *DirectoryUserApplyService) enterInventoryDriftPage(ctx context.Context) (context.Context, func(), error) {
	if s == nil || s.executor == nil {
		return nil, nil, identity.InvalidInputError{Field: "reference_directory_user_inventory_page"}
	}
	bounded, done, err := (composedPasswordReset{state: s.state}).enter(ctx, s.tenant)
	if err != nil {
		return nil, nil, err
	}
	if !directoryUserPreviewReady(s.state) {
		done()
		return nil, nil, identity.UnavailableError{}
	}
	return bounded, done, nil
}

func directoryUserInventoryPagePublication(ctx context.Context, state *storeState) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed || state.lifetime.Err() != nil {
		return identity.UnavailableError{}
	}
	return nil
}

func (DirectoryUserInventoryDriftPageCustody) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "reference.DirectoryUserInventoryDriftPageCustody(redacted)")
}

func (DirectoryUserInventoryDriftPageCustody) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (DirectoryUserInventoryDriftPageCustody) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
