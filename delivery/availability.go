package delivery

import (
	"context"
	"slices"
)

// AvailableLocales returns sorted, caller-owned locale tags for one exact
// template ID, version and channel. It reveals catalog metadata only, never
// template source, message variables or recipients. It does not negotiate a
// locale, select a fallback or guarantee a message will pass Render validation.
//
// Missing profiles return ErrNotFound without substituting another version or
// channel. Nil/uninitialized renderers and invalid bounded inputs return
// ErrInvalidInput. Cancellation returns no partial list. Like Render, this
// method is safe for concurrent calls on a constructed immutable renderer.
func (r *TemplateRenderer) AvailableLocales(ctx context.Context, templateID string, version uint64, channel Channel) ([]string, error) {
	if ctx == nil {
		return nil, ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r == nil || len(r.catalog) == 0 || !printableASCII(templateID, 1, 128) || version == 0 || !validChannel(channel) {
		return nil, ErrInvalidInput
	}

	var locales []string
	for key := range r.catalog {
		if key.id == templateID && key.version == version && key.channel == channel {
			locales = append(locales, key.locale)
		}
	}
	slices.Sort(locales)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(locales) == 0 {
		return nil, ErrNotFound
	}
	return locales, nil
}
