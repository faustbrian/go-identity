package reference

import (
	"context"
	"slices"

	ssohttp "github.com/faustbrian/go-identity/http/sso"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
	"github.com/faustbrian/go-sso/saml"
)

var _ ssohttp.SAMLLogoutRequestOwner = enterpriseSAMLHTTP{}
var _ ssohttp.SAMLLogoutRequestRelayOwner = enterpriseSAMLHTTP{}
var _ ssohttp.SAMLLogoutResponseRelayOwner = enterpriseSAMLHTTP{}
var _ ssohttp.SAMLLogoutStartOwner = enterpriseSAMLHTTP{}
var _ ssohttp.SAMLLogoutOwner = enterpriseSAMLHTTP{}

func (a enterpriseSAMLHTTP) HandleSAMLLogoutRequest(ctx context.Context, request ssohttp.SAMLLogoutRequest) (ssohttp.SAMLLogoutRequestResult, error) {
	result, err := a.HandleSAMLLogoutRequestWithRelayState(ctx, request, "")
	return result.SAMLLogoutRequestResult, err
}

func (a enterpriseSAMLHTTP) HandleSAMLLogoutRequestWithRelayState(ctx context.Context, request ssohttp.SAMLLogoutRequest, relay string) (ssohttp.SAMLLogoutRequestRelayResult, error) {
	var out ssohttp.SAMLLogoutRequestRelayResult
	n := a.native
	if n == nil || n.http == nil || !n.http.Logout || n.logout == nil ||
		request.TenantID != n.tenant || request.ProviderID != string(n.profile.ProviderID) {
		return out, sso.ErrForbidden
	}
	var values []string
	if relay != "" {
		values = []string{relay}
	}
	result, err := n.logout.requests.HandleRequestWithRelayState(ctx, ssopg.ProviderSAMLIDPLogoutRequest{
		ProviderID: n.profile.ProviderID, SAMLRequest: []string{request.SAMLRequest},
	}, values)
	return projectEnterpriseSAMLIDPLogoutRequest(result, err)
}

func projectEnterpriseSAMLIDPLogoutRequest(result ssopg.ProviderSAMLIDPLogoutRelayResult, err error) (ssohttp.SAMLLogoutRequestRelayResult, error) {
	out := ssohttp.SAMLLogoutRequestRelayResult{SAMLLogoutRequestResult: ssohttp.SAMLLogoutRequestResult{LocalRevocations: slices.Clone(result.LocalRevocations)}}
	if err != nil {
		return out, err
	}
	if fields, deliver := result.Response(); deliver {
		out.Destination, out.SAMLResponse = fields.Destination, fields.SAMLResponse
		out.RelayState, _ = result.RelayState()
	}
	return out, nil
}

func (a enterpriseSAMLHTTP) StartSSOSAMLLogout(ctx context.Context, request ssohttp.ProviderLogoutStartRequest) (ssohttp.SAMLLogoutStartResult, error) {
	n := a.native
	if n == nil || n.http == nil || !n.http.LogoutStart || n.logoutStart == nil ||
		request.TenantID != n.tenant || request.ProviderID != string(n.profile.ProviderID) {
		return ssohttp.SAMLLogoutStartResult{}, sso.ErrForbidden
	}
	input := ssopg.ProviderLogoutStartRequest{ProviderID: string(n.profile.ProviderID), IdempotencyKey: request.IdempotencyKey, FinalRedirect: request.FinalRedirect}
	browser := ssopg.ProviderLogoutBrowser{Session: request.Session, CSRF: request.CSRF, Origin: request.Origin}
	if n.logoutStart.remote == nil {
		result, err := n.logoutStart.local.Start(ctx, input, browser)
		return ssohttp.SAMLLogoutStartResult{LocalRevocation: result.LocalRevocation, LocalOnly: result.LocalOnly}, err
	}
	result, err := n.logoutStart.remote.Start(ctx, input, browser)
	out := ssohttp.SAMLLogoutStartResult{LocalRevocation: result.LocalRevocation, LocalOnly: result.LocalOnly}
	if redirect, ok := result.ProviderRedirect(); err == nil && ok {
		out.ProviderRedirect = redirect.String()
	}
	return out, err
}

func (a enterpriseSAMLHTTP) SettleSAMLLogoutResponse(ctx context.Context, request ssohttp.SAMLLogoutResponseRequest) (ssohttp.SAMLLogoutResponseResult, error) {
	return a.settleSAMLLogoutResponse(ctx, request, "")
}

func (a enterpriseSAMLHTTP) SettleSAMLLogoutResponseWithRelayState(ctx context.Context, request ssohttp.SAMLLogoutResponseRequest, relay string) (ssohttp.SAMLLogoutResponseResult, error) {
	if relay == "" {
		return ssohttp.SAMLLogoutResponseResult{}, saml.InvalidLogoutRequestError{}
	}
	return a.settleSAMLLogoutResponse(ctx, request, relay)
}

func (a enterpriseSAMLHTTP) settleSAMLLogoutResponse(ctx context.Context, request ssohttp.SAMLLogoutResponseRequest, relay string) (ssohttp.SAMLLogoutResponseResult, error) {
	n := a.native
	var out ssohttp.SAMLLogoutResponseResult
	if n == nil || n.http == nil || !n.http.Logout || n.logoutStart == nil || n.logoutStart.remote == nil ||
		request.TenantID != n.tenant || request.ProviderID != string(n.profile.ProviderID) {
		return out, sso.ErrForbidden
	}
	input := ssopg.ProviderSAMLLogoutResponseRequest{
		ProviderID: n.profile.ProviderID, SAMLResponse: []string{request.SAMLResponse},
	}
	var result ssopg.ProviderSAMLLogoutResponseResult
	var err error
	if relay != "" {
		if !n.logoutStart.relayState {
			return out, sso.ErrForbidden
		}
		result, err = n.logoutStart.remote.SettleResponseWithRelayState(ctx, input, []string{relay})
	} else {
		result, err = n.logoutStart.remote.SettleResponse(ctx, input)
	}
	return projectEnterpriseSAMLLogoutResponse(result, err)
}

func projectEnterpriseSAMLLogoutResponse(result ssopg.ProviderSAMLLogoutResponseResult, err error) (ssohttp.SAMLLogoutResponseResult, error) {
	var out ssohttp.SAMLLogoutResponseResult
	out.LocalRevocation = result.LocalRevocation
	if err != nil {
		return out, err
	}
	if redirect, ok := result.FinalRedirect(); ok {
		out.FinalRedirect = redirect.String()
	}
	return out, nil
}
