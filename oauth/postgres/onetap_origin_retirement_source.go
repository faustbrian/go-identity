package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func oneTapRetirementSource(a ProviderDisableAdmission) kernel.OneTapOriginRetirementSource {
	return kernel.OneTapOriginRetirementSource{CascadeID: a.CascadeID, SourceCommandID: a.Disable.CommandID, SourceGeneration: a.Generation,
		ProviderID: a.Disable.Key.ProviderID, ProviderEpoch: a.Disable.ExpectedVersion, ProviderVersion: a.Disable.Next.ProfileVersion, DisabledVersion: a.Disable.Next.Version}
}

func (s *OneTapStartService) oneTapRetirementAdmission(ctx context.Context, row pgx.Row, operator *ProviderAuthorityOperator, r OneTapOriginRetirementRequest) (ProviderDisableAdmission, error) {
	c := s.config()
	selected := c.ProviderAuthority.original()
	a, err := decodeProviderDisableAdmission(ctx, row, c.TenantID, r.SourceCommandID, operator.actor)
	if err != nil {
		return ProviderDisableAdmission{}, err
	}
	if a.CascadeID == "" || a.CascadeID != r.CascadeID || a.Disable.Key != selected.key || a.Disable.ExpectedVersion != selected.epoch ||
		a.Disable.Next.ProfileVersion != s.selected.ProviderVersion || a.Disable.Next.Enabled || a.Generation != 1 {
		return ProviderDisableAdmission{}, identity.ForbiddenError{}
	}
	return a, nil
}

func (p *oneTapRetirementPhase) requireOneTapRetirementAdmission(ctx context.Context, w kernel.Work) error {
	rows, err := w.Query(ctx, providerDisableCascadeReadSQL(p.operator.authority.cascadeTable), string(p.service.config().TenantID), string(p.request.SourceCommandID))
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.ForbiddenError{}
	}
	a, err := p.service.oneTapRetirementAdmission(ctx, rows, p.operator, p.request)
	if err != nil {
		return err
	}
	if rows.Next() {
		return identity.UnavailableError{}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if oneTapRetirementSource(a) != oneTapRetirementSource(p.admission) {
		return identity.ForbiddenError{}
	}
	return nil
}
