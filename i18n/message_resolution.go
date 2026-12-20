package i18n

import (
	"context"
	"fmt"
	"slices"
)

// MessageResolveInput selects an ordinary public message without inventing a
// domain error. Sources have ResolveInput's bounds and trust contract: Session
// is already authenticated and Cookie is already integrity-checked. Neither is
// authenticated here. Default must be canonical and supported. Fallbacks may
// contain at most 16 distinct canonical supported locales, including Default;
// when absent, Default must contain the message; header exclusions can select
// another eligible catalog locale. Parameters retain their declared final-output
// contexts and must exactly match the message.
// All input is caller-owned and must remain immutable during the call.
type MessageResolveInput struct {
	MessageID      MessageID
	Parameters     []Parameter
	Explicit       string
	Session        string
	Cookie         string
	AcceptLanguage string
	Default        string
	Fallbacks      []Locale
}

func (MessageResolveInput) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("i18n.MessageResolveInput(redacted)"))
}

// ResolveMessage negotiates explicit > authenticated stored preference > trusted
// cookie > Accept-Language > configured fallback, then renders the exact typed
// message from the same immutable snapshot. Unsupported preferences fall through;
// malformed sources and exclusions fail closed just as in DefaultResolver.
// Only locales containing this message are eligible; no accepted preference is
// persisted. It performs no IO, error classification, channel escaping or delivery.
// Every failure returns a zero result and a redacted typed error.
func (s *CatalogStore) ResolveMessage(ctx context.Context, input MessageResolveInput) (RenderedMessage, error) {
	if ctx == nil || s == nil {
		return RenderedMessage{}, CatalogConflictError{}
	}
	if err := ctx.Err(); err != nil {
		return RenderedMessage{}, err
	}
	if len(input.Fallbacks) > 16 {
		return RenderedMessage{}, InvalidLocaleError{}
	}
	sources, err := prepareLocaleSources(localeSources{
		explicit: input.Explicit, session: input.Session, cookie: input.Cookie,
		acceptLanguage: input.AcceptLanguage, defaultLocale: input.Default,
	}, nil, input.Fallbacks)
	if err != nil {
		return RenderedMessage{}, err
	}
	snapshot := s.snapshot.Load()
	if snapshot == nil {
		return RenderedMessage{}, CatalogConflictError{}
	}
	for i, locale := range input.Fallbacks {
		canonical, err := CanonicalLocale(string(locale))
		if err != nil || canonical != locale || snapshot.messages[locale] == nil || slices.Contains(input.Fallbacks[:i], locale) {
			return RenderedMessage{}, InvalidLocaleError{}
		}
	}
	if err := validateLocaleHeader(snapshot, sources, nil); err != nil {
		return RenderedMessage{}, err
	}
	if !stableName(string(input.MessageID), true) {
		return RenderedMessage{}, MissingMessageError{}
	}
	selected, err := selectMessageLocale(ctx, snapshot, input.MessageID, sources, DefaultMatcher{}, nil, input.Fallbacks)
	if err != nil {
		return RenderedMessage{}, err
	}
	return renderSnapshot(ctx, snapshot, selected, input.MessageID, input.Parameters)
}
