package passwordpostgres

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/i18n"
	password "github.com/faustbrian/go-identity/password"
)

// Only fresh admitted generation calls this reader. The delivery owner's
// encrypted checkpoint retains the rendered locale for repeat and recovery.
func (p *emailManagementPhase) deliveryLocales(ctx context.Context) (locales []string, err error) {
	if ctx == nil || p == nil || p.service == nil || p.service.config == nil {
		return nil, password.ErrPasswordWork
	}
	defer func() {
		if recover() != nil {
			locales, err = nil, identity.UnavailableError{}
		}
		if cause := identity.CallerCause(ctx); cause != nil {
			locales, err = nil, cause
		}
	}()
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	c := p.service.config()
	if p.currentAddress != nil && !p.currentAddress.confirmation {
		return slices.Clone(p.deliveryConfig().Locales), nil
	}
	if c.PreferredLocale == nil {
		return slices.Clone(c.Delivery.Locales), nil
	}
	if err := validateEmailManagementDeliveryLocales(c, p.link.Binding.OperationID); err != nil {
		return nil, err
	}
	original, err := p.primary.Original()
	if err != nil {
		return nil, err
	}
	bound, err := original.Bindings()
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	request := p.primary.custody().request
	binding := p.link.Binding
	if bound.TenantID != binding.TenantID || bound.UserID != binding.UserID || request.TenantID != binding.TenantID || request.CommandID != binding.CommandID || request.Session.Token() == "" {
		return nil, password.ErrPasswordWork
	}
	preferred, err := c.PreferredLocale(ctx, bound.TenantID, bound.UserID, request.Session)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	selected := c.Delivery.Locales[0]
	if slices.Contains(c.Delivery.Locales, preferred) {
		selected = preferred
	}
	return []string{selected}, nil
}

func validateEmailManagementPreferredLocales(c EmailManagementConfig, action string) error {
	if c.PreferredLocale != nil && action != "identity.email.verification-send" {
		return password.ErrPasswordWork
	}
	return validateEmailManagementDeliveryLocales(c, action)
}

func validateEmailManagementDeliveryLocales(c EmailManagementConfig, action string) error {
	if c.PreferredLocale == nil {
		return nil
	}
	if action != "identity.email.verification-send" && action != "identity.email.change-request" {
		return password.ErrPasswordWork
	}
	if len(c.Delivery.Locales) == 0 || len(c.Delivery.Locales) > 16 {
		return password.ErrPasswordWork
	}
	for i, locale := range c.Delivery.Locales {
		if len(locale) > 35 || slices.Contains(c.Delivery.Locales[:i], locale) {
			return password.ErrPasswordWork
		}
		canonical, err := i18n.CanonicalLocale(locale)
		if err != nil || string(canonical) != locale {
			return password.ErrPasswordWork
		}
	}
	return nil
}
