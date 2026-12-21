package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

var proxyPreviewAssociationProfile = sha256.Sum256([]byte("identity.oauth.proxy-preview-account-association.v1"))

// Attribution is created only after the native callback authenticates provider
// evidence and freezes account admission. It is not identity/link authority and
// says nothing about a production artifact or any pre-open anonymous flow.
type proxyPreviewAssociation struct {
	tenant                                  identity.TenantID
	user                                    identity.UserID
	account                                 identity.AccountID
	flow                                    identity.PreAuthTransactionID
	origin, callback                        identity.CommandID
	accountVersion, linkVersion, generation uint64
}

func proxyPreviewAssociationFromCommand(l proxyPreviewBindingLocator, generation uint64, c identity.Command) (proxyPreviewAssociation, error) {
	deny := func() (proxyPreviewAssociation, error) { return proxyPreviewAssociation{}, identity.ForbiddenError{} }
	if _, err := identity.ParseCommandID(string(l.OriginCommand)); err != nil {
		return deny()
	}
	if generation == 0 || l.OriginCommand == l.CallbackCommand || string(l.OriginCommand) == string(l.Flow) {
		return deny()
	}
	f, ok := c.Feature()
	if !ok || f.Binding.TenantID != l.Tenant || f.Binding.CommandID != l.CallbackCommand || f.Binding.AnonymousFlowID != string(l.Flow) {
		return deny()
	}
	a, err := kernel.OAuthSigninAccount(c)
	if err != nil || a.Account.TenantID != l.Tenant {
		return deny()
	}
	return proxyPreviewAssociation{tenant: l.Tenant, user: a.Account.UserID, account: a.Account.ID, flow: l.Flow,
		origin: l.OriginCommand, callback: l.CallbackCommand, accountVersion: a.Account.Version, linkVersion: a.SocialLinkVersion, generation: generation}, nil
}

func (p *signinCallbackPhase) proxyPreviewAccountAssociation(c identity.Command) (proxyPreviewAssociation, bool, error) {
	if p.preview == nil {
		return proxyPreviewAssociation{}, false, nil
	}
	f, ok := p.original.Feature()
	if !ok {
		return proxyPreviewAssociation{}, false, identity.ForbiddenError{}
	}
	selected := false
	for _, field := range f.Fields {
		if field.Name != "oauth.proxy.account-association" {
			continue
		}
		if field.Value.Kind != identity.FeatureBytes || !bytes.Equal(field.Value.Bytes, proxyPreviewAssociationProfile[:]) {
			return proxyPreviewAssociation{}, false, identity.ForbiddenError{}
		}
		selected = true
	}
	if !selected {
		return proxyPreviewAssociation{}, false, nil
	}
	if p.execution == nil || c != p.command {
		return proxyPreviewAssociation{}, false, identity.ForbiddenError{}
	}
	a, err := proxyPreviewAssociationFromCommand(p.preview.row.locator, p.execution.generation, c)
	return a, true, err
}

func (a proxyPreviewAssociation) bindings() []any {
	// The native command and locator parsers already validated both IDs.
	origin, _ := base64.RawURLEncoding.DecodeString(string(a.origin))
	callback, _ := base64.RawURLEncoding.DecodeString(string(a.callback))
	return []any{string(a.tenant), string(a.flow), origin, callback, string(a.user), string(a.account), a.accountVersion, a.linkVersion, a.generation}
}

func (p *signinCallbackPhase) writeProxyPreviewAccountAssociation(ctx context.Context, w kernel.Work, c identity.Command) error {
	a, selected, err := p.proxyPreviewAccountAssociation(c)
	if err != nil || !selected {
		return err
	}
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return err
	}
	// Session issuance and exact preview-row consumption have already succeeded
	// provisionally in this Work. An error here aborts both; no standalone write
	// or post-commit attribution is permitted.
	n, err := w.Exec(ctx, proxyPreviewAssociationInsertSQL(p.service.start.config.Schema), a.bindings()...)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *signinCallbackPhase) checkProxyPreviewAccountAssociation(ctx context.Context, w kernel.Work, c identity.Command) error {
	a, selected, err := p.proxyPreviewAccountAssociation(c)
	if err != nil || !selected {
		return err
	}
	if err := w.RequireFeatureExecutionCommand(ctx, p, c); err != nil {
		return err
	}
	rows, err := w.Query(ctx, proxyPreviewAssociationCheckSQL(p.service.start.config.Schema), a.bindings()...)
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
	var matches bool
	if err := rows.Scan(&matches); err != nil {
		return err
	}
	if !matches || rows.Next() {
		return identity.ForbiddenError{}
	}
	return rows.Err()
}

func proxyPreviewAssociationInsertSQL(schema string) string {
	s := rpQuotedSchema(schema)
	return `INSERT INTO ` + s + `.proxy_preview_account_associations
 (tenant_id,flow_id,origin_command_id,callback_command_id,user_id,account_id,account_version,social_link_version,preparation_generation)
 SELECT tenant_id,flow_id,origin_command_id,callback_command_id,$5,$6,$7::numeric,$8::numeric,$9::numeric
 FROM ` + s + `.proxy_preview_bindings
 WHERE tenant_id=$1 AND flow_id=$2 AND origin_command_id=$3 AND callback_command_id=$4 AND version=2`
}

func proxyPreviewAssociationCheckSQL(schema string) string {
	return `SELECT true FROM ` + rpQuotedSchema(schema) + `.proxy_preview_account_associations
 WHERE tenant_id=$1 AND flow_id=$2 AND origin_command_id=$3 AND callback_command_id=$4
 AND user_id=$5 AND account_id=$6 AND account_version=$7::numeric
 AND social_link_version=$8::numeric AND preparation_generation=$9::numeric`
}
