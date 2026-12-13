package reference

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// ObserveInventoryDriftPage begins a bounded native Group inventory preview.
// The graph must explicitly select validated Group-preview history and its
// separate Group inventory inspection permission. Only positive direct User
// references are classified. User lookup covers the whole native inventory
// unless the graph explicitly selects TargetedUserPreview. Native budgets,
// the edge ceiling, source epoch and original deadlines still apply. No Apply,
// HTTP route, source authority or generation advancement is added.
func (s *DirectoryGroupApplyService) ObserveInventoryDriftPage(ctx context.Context, request ssopg.DirectoryGroupInventoryDriftRequest) (ssopg.DirectoryGroupInventoryDriftPage, error) {
	bounded, done, err := s.enterInventoryDriftPage(ctx)
	if err != nil {
		return ssopg.DirectoryGroupInventoryDriftPage{}, err
	}
	defer done()
	page, err := s.executor.ObserveInventoryDriftPage(bounded, request)
	if err != nil {
		return ssopg.DirectoryGroupInventoryDriftPage{}, err
	}
	if err := directoryGroupInventoryPagePublication(bounded, s.state); err != nil {
		return ssopg.DirectoryGroupInventoryDriftPage{}, err
	}
	return page, nil
}

// ContinueInventoryDriftPage continues this exact native owner's in-process
// preview under the original initialized graph and tenant. Foreign cursors,
// changed authority and expired original custody return no page or successor.
// It does not refresh source authority or consume the read-only cursor.
func (s *DirectoryGroupApplyService) ContinueInventoryDriftPage(ctx context.Context, cursor ssopg.DirectoryGroupInventoryDriftPageCursor, budget ssopg.DirectoryGroupInventoryDriftPageBudget) (ssopg.DirectoryGroupInventoryDriftPage, error) {
	bounded, done, err := s.enterInventoryDriftPage(ctx)
	if err != nil {
		return ssopg.DirectoryGroupInventoryDriftPage{}, err
	}
	defer done()
	page, err := s.executor.ContinueInventoryDriftPage(bounded, cursor, budget)
	if err != nil {
		return ssopg.DirectoryGroupInventoryDriftPage{}, err
	}
	if err := directoryGroupInventoryPagePublication(bounded, s.state); err != nil {
		return ssopg.DirectoryGroupInventoryDriftPage{}, err
	}
	return page, nil
}

// DirectoryGroupInventoryDriftPageCustody is an explicitly selected read-only
// native retention handle. Copies share the exact initialized graph, tenant,
// Group executor and existing configured envelope owner. Every operation must
// re-enter that original graph's lifetime; recreating a graph does not revive
// an old handle. Retained native bytes may instead be supplied to a separately
// initialized identical selection while their original authority remains valid.
// It owns no source authority, worker, storage, Apply or shutdown operation.
type DirectoryGroupInventoryDriftPageCustody struct {
	service DirectoryGroupApplyService
	native  *ssopg.DirectoryGroupInventoryDriftPageCustody
}

// RetainInventoryDriftPages explicitly selects native encrypted Group-preview
// retention using this initialized graph's existing envelope and key reference.
// No credentials, source configuration, permission or envelope keys may be
// supplied by the caller. Selection performs no I/O or authority observation.
func (s *DirectoryGroupApplyService) RetainInventoryDriftPages(ctx context.Context) (*DirectoryGroupInventoryDriftPageCustody, error) {
	bounded, done, err := s.enterInventoryDriftPage(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	directory := s.state.features.directorySync
	if directory == nil || directory.groups == nil || directory.groups.executor != s.executor {
		return nil, identity.UnavailableError{}
	}
	provider := directory.provider
	native, err := ssopg.NewDirectoryGroupInventoryDriftPageCustody(s.executor, provider.Envelope, provider.KeyReference)
	if err != nil {
		return nil, err
	}
	if err := directoryGroupInventoryPagePublication(bounded, s.state); err != nil {
		return nil, err
	}
	return &DirectoryGroupInventoryDriftPageCustody{service: *s, native: native}, nil
}

// SealCursor explicitly exports authenticated native server-internal bytes
// for a cursor from the same Group executor. The caller owns those bytes and
// may retain them across graph/process restarts; they are not a client token,
// permission or checkpoint. Original native scope, epoch and deadlines remain
// unchanged. Missing, foreign, closed or expired custody exports no bytes.
func (s *DirectoryGroupInventoryDriftPageCustody) SealCursor(ctx context.Context, cursor ssopg.DirectoryGroupInventoryDriftPageCursor) ([]byte, error) {
	if s == nil || s.native == nil {
		return nil, identity.InvalidInputError{Field: "reference_directory_group_inventory_page_custody"}
	}
	bounded, done, err := s.service.enterInventoryDriftPage(ctx)
	if err != nil {
		return nil, err
	}
	defer done()
	wire, err := s.native.SealCursor(bounded, cursor)
	if err == nil {
		err = directoryGroupInventoryPagePublication(bounded, s.service.state)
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
func (s *DirectoryGroupInventoryDriftPageCustody) Continue(ctx context.Context, retained []byte, budget ssopg.DirectoryGroupInventoryDriftPageBudget) (ssopg.DirectoryGroupInventoryDriftPage, error) {
	if s == nil || s.native == nil {
		return ssopg.DirectoryGroupInventoryDriftPage{}, identity.InvalidInputError{Field: "reference_directory_group_inventory_page_custody"}
	}
	bounded, done, err := s.service.enterInventoryDriftPage(ctx)
	if err != nil {
		return ssopg.DirectoryGroupInventoryDriftPage{}, err
	}
	defer done()
	page, err := s.native.Continue(bounded, retained, budget)
	if err != nil {
		return ssopg.DirectoryGroupInventoryDriftPage{}, err
	}
	if err := directoryGroupInventoryPagePublication(bounded, s.service.state); err != nil {
		return ssopg.DirectoryGroupInventoryDriftPage{}, err
	}
	return page, nil
}

func (s *DirectoryGroupApplyService) enterInventoryDriftPage(ctx context.Context) (context.Context, func(), error) {
	if s == nil || s.executor == nil {
		return nil, nil, identity.InvalidInputError{Field: "reference_directory_group_inventory_page"}
	}
	bounded, done, err := (composedPasswordReset{state: s.state}).enter(ctx, s.tenant)
	if err != nil {
		return nil, nil, err
	}
	if !directoryGroupPreviewReady(s.state) {
		done()
		return nil, nil, identity.UnavailableError{}
	}
	return bounded, done, nil
}

func directoryGroupInventoryPagePublication(ctx context.Context, state *storeState) error {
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

func (DirectoryGroupInventoryDriftPageCustody) Format(s fmt.State, _ rune) {
	_, _ = fmt.Fprint(s, "reference.DirectoryGroupInventoryDriftPageCustody(redacted)")
}

func (DirectoryGroupInventoryDriftPageCustody) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

func (DirectoryGroupInventoryDriftPageCustody) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
