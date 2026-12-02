package sessionhttp

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strconv"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// Keep the full JSON response within the existing route limit, even when
// escaped field names and values each require six bytes per source byte.
const maximumGetEnrichmentBytes = 1024

// GetEnrichmentConfig explicitly selects the display callback and schema for
// authenticated GET only. The callback must obey its context and return only
// display data safe for the session owner. At most 1 KiB of field-name bytes
// and 1 KiB of value bytes are allowed. Never include a credential, a private
// authority binding, or data the caller is not allowed to see.
type GetEnrichmentConfig struct {
	Provider session.SessionEnricher
	Config   session.EnrichmentConfig
}

func (GetEnrichmentConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.GetEnrichmentConfig(redacted)")
}

func (GetEnrichmentConfig) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (GetEnrichmentConfig) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// GetEnrichmentResponse contains only the opted-in display fields. The
// decimal schema version is a string to preserve the full uint64 range in JSON.
// Neither the version nor any value is reusable authority.
type GetEnrichmentResponse struct {
	SchemaVersion string            `json:"schemaVersion"`
	Values        map[string]string `json:"values"`
}

func (GetEnrichmentResponse) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.GetEnrichmentResponse(redacted)")
}

type getEnricher struct {
	service *session.EnrichmentService
	version string
	names   []string
}

func newGetEnricher(selection *GetEnrichmentConfig) (*getEnricher, error) {
	if selection == nil {
		return nil, nil
	}
	cfg := selection.Config
	if cfg.Schema.MaxBytes > maximumGetEnrichmentBytes {
		return nil, identityhttp.ErrInvalidInput
	}
	owner, err := session.NewEnrichmentService(selection.Provider, cfg)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	var nameBytes int
	for _, name := range cfg.Schema.FieldNames {
		nameBytes += len(name)
	}
	if nameBytes > maximumGetEnrichmentBytes {
		return nil, identityhttp.ErrInvalidInput
	}
	return &getEnricher{service: owner, version: strconv.FormatUint(cfg.Schema.Version, 10), names: slices.Clone(cfg.Schema.FieldNames)}, nil
}

func (e *getEnricher) project(ctx context.Context, admission session.GetResult, now time.Time) (*GetEnrichmentResponse, error) {
	if err := admission.ValidateAt(now); err != nil {
		return nil, err
	}
	bounded, stop := context.WithTimeout(ctx, admission.ValidUntil().Sub(now))
	defer stop()
	projection, err := e.service.Enrich(bounded, admission.Session)
	if err != nil || projection.Values == nil {
		return nil, err
	}
	values := make(map[string]string, len(e.names))
	for i, name := range e.names {
		values[name] = projection.Values[i]
	}
	return &GetEnrichmentResponse{SchemaVersion: e.version, Values: values}, nil
}
