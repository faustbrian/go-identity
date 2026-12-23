package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
)

// localizationService is the graph's direct identity.i18n.resolve operation.
type localizationService struct {
	state    *storeState
	selected *localePreferenceState
}

var _ i18n.LocalizationService = (*localizationService)(nil)

// Localization returns the direct, read-only identity.i18n.resolve operation
// over the selected resolver and catalogs (LocalePreferences). The caller
// supplies every locale input (explicit, session, cookie, Accept-Language);
// an empty Default takes the configured fallback locale. It never reads or
// writes a stored preference, and the localized envelope keeps the machine
// code, original message ID, parameters and errors.Is/As on the original
// error. Calls are bounded by the feature timeout and denied after Close;
// an unselected localization returns UnavailableError.
func (f FeatureSet) Localization() (i18n.LocalizationService, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed || f.state.features.localePreferences == nil || f.state.features.localePreferences.resolver == nil {
		return nil, identity.UnavailableError{}
	}
	return &localizationService{state: f.state, selected: f.state.features.localePreferences}, nil
}

func (s *localizationService) I18nResolve(ctx context.Context, request i18n.I18nResolveRequest) (i18n.I18nResolveResult, error) {
	w, done, err := s.state.enterFeature(ctx, false)
	if err != nil {
		return i18n.I18nResolveResult{}, err
	}
	defer done()
	input := request.Input
	if input.Default == "" {
		input.Default = s.selected.defaultLocale
	}
	return s.selected.resolver.I18nResolve(w, i18n.I18nResolveRequest{Input: input})
}
