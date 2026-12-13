package session

import (
	"context"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// VersionedDevice is the explicitly selected self-list projection for a later
// owned-session compare-and-swap action. Version is the retained primary row's
// session version, not authority or a reusable authentication admission. Device
// retains the ordinary display metadata semantics; no proof or token is exposed.
type VersionedDevice struct {
	Device
	Version SessionVersion
}

// VersionedListResult is an owned bounded self-session page with exact retained
// row versions. It has the same filtering, keyset and non-snapshot semantics as
// ListResult; a later action must reauthorize and compare the selected version.
type VersionedListResult struct {
	Sessions   []VersionedDevice
	NextCursor string
}

// AdmittedVersionedListResult carries the original exclusive admission deadline,
// never a renewed admission. A transport must withhold late metadata disclosure.
type AdmittedVersionedListResult struct {
	VersionedListResult
	AdmissionExpiresAt time.Time
}

// ListVersioned explicitly selects exact retained row versions from the same
// authenticated, currently authorized bounded self-list scan. It performs no
// extra row read and grants no right to revoke a session or bypass a later CAS.
func (s *ListService) ListVersioned(ctx context.Context, request ListRequest) (VersionedListResult, error) {
	out, err := s.list(ctx, request, nil)
	return out.VersionedListResult, err
}

// ListVersionedWithAdmission applies the same current self-list authorization,
// original validity bounds and synchronous quota contract as ListWithAdmission.
// The selected version comes only from the already checked primary page.
func (s *ListService) ListVersionedWithAdmission(ctx context.Context, request ListRequest, admit func(context.Context, identity.UserID) error) (AdmittedVersionedListResult, error) {
	if admit == nil {
		return AdmittedVersionedListResult{}, ErrInvalidInput
	}
	return s.list(ctx, request, admit)
}

func unversionedList(result VersionedListResult) ListResult {
	out := ListResult{NextCursor: result.NextCursor}
	if result.Sessions != nil {
		out.Sessions = make([]Device, len(result.Sessions))
		for i, device := range result.Sessions {
			out.Sessions[i] = device.Device
		}
	}
	return out
}

// Format redacts identifying display metadata and retained row versions.
func (VersionedDevice) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("session.VersionedDevice(redacted)"))
}

// Format redacts identifying metadata, row versions and cursor linkage.
func (VersionedListResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("session.VersionedListResult(redacted)"))
}

// MarshalJSON denies implicit identifying metadata and row-version export.
func (VersionedDevice) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalJSON denies implicit identifying metadata, version and cursor export.
func (VersionedListResult) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }

// MarshalText denies implicit identifying metadata, version and cursor export.
func (VersionedListResult) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }
