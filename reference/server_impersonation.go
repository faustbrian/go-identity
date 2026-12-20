package reference

import (
	identityhttp "github.com/faustbrian/go-identity/http"
	impersonationhttp "github.com/faustbrian/go-identity/http/impersonation"
)

func (s *Server) impersonationFeature(network identityhttp.NetworkConfig) (*identityhttp.Feature, error) {
	if s.state.features == nil || s.state.features.impersonation == nil {
		return nil, nil
	}
	n := s.state.features.impersonation
	var ops []identityhttp.OperationDescriptor
	var err error
	if n.direct {
		ops, err = s.directImpersonationOperations(network, n)
	} else if n.requiredApprovals > 1 {
		ops, err = s.configurableImpersonationOperations(network, n)
	} else {
		ops, err = s.singleApprovalImpersonationOperations(network, n)
	}
	if err != nil {
		return nil, err
	}
	if n.httpRevoke {
		config := impersonationhttp.RevokeConfig{
			Network: network, TrustedOrigins: n.origins, OriginalCookieName: n.cookie,
			Native: n.native, Rate: n.admin, MaximumDuration: s.budget,
		}
		var revoke identityhttp.Feature
		if n.direct {
			revoke, err = impersonationhttp.NewDirectRevokeFeature(config)
		} else if n.requiredApprovals > 1 {
			revoke, err = impersonationhttp.NewConfigurableRevokeFeature(config, n.requiredApprovals)
		} else {
			revoke, err = impersonationhttp.NewRevokeFeature(config)
		}
		if err != nil {
			return nil, err
		}
		ops = append(ops, revoke.Operations()...)
	}
	if n.httpRequest {
		request, err := impersonationhttp.NewRequestFeature(impersonationhttp.RequestConfig{
			Network: network, TrustedOrigins: n.origins, OriginalCookieName: n.cookie,
			Native: n.keyedRequest, Rate: n.admin, MaximumDuration: s.budget,
		}, n.requiredApprovals)
		if err != nil {
			return nil, err
		}
		ops = append(ops, request.Operations()...)
	}
	if n.httpApproval {
		approval, err := impersonationhttp.NewApproveFeature(impersonationhttp.ApproveConfig{
			Network: network, TrustedOrigins: n.origins, OriginalCookieName: n.cookie,
			Native: n.keyedApproval, Rate: n.admin, MaximumDuration: s.budget,
		}, n.requiredApprovals)
		if err != nil {
			return nil, err
		}
		ops = append(ops, approval.Operations()...)
	}
	if len(ops) == 0 {
		return nil, nil
	}
	for i := range ops {
		ops[i].Handler = &passkeyLifetimeHandler{state: s.state, next: ops[i].Handler}
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/impersonation", Operations: ops})
	return &feature, err
}

func (s *Server) directImpersonationOperations(network identityhttp.NetworkConfig, n *impersonationState) ([]identityhttp.OperationDescriptor, error) {
	var ops []identityhttp.OperationDescriptor
	if n.httpStart {
		start, err := impersonationhttp.NewDirectStartFeature(impersonationhttp.DirectStartConfig{
			Network: network, TrustedOrigins: n.origins, OriginalCookieName: n.cookie,
			Native: n.keyed, Rate: n.admin, MaximumDuration: s.budget,
		})
		if err != nil {
			return nil, err
		}
		stop, err := impersonationhttp.NewDirectStopFeature(impersonationhttp.StopConfig{
			Network: network, TrustedOrigins: n.origins, OriginalCookieName: n.cookie,
			Native: n.native, MaximumDuration: s.budget,
		})
		if err != nil {
			return nil, err
		}
		ops = append(ops, start.Operations()...)
		ops = append(ops, stop.Operations()...)
	}
	if n.httpQuorum {
		quorum, err := impersonationhttp.NewDirectQuorumReadFeature(impersonationhttp.QuorumConfig{
			Network: network, OriginalCookieName: n.cookie, Native: n.native, Rate: n.admin, MaximumDuration: s.budget,
		})
		if err != nil {
			return nil, err
		}
		ops = append(ops, quorum.Operations()...)
	}
	return ops, nil
}

func (s *Server) singleApprovalImpersonationOperations(network identityhttp.NetworkConfig, n *impersonationState) ([]identityhttp.OperationDescriptor, error) {
	start := impersonationhttp.StartConfig{
		Network: network, TrustedOrigins: n.origins, OriginalCookieName: n.cookie,
		Native: n.keyed, MaximumDuration: s.budget,
		Rate: n.admin,
	}
	var feature identityhttp.Feature
	var err error
	switch {
	case n.httpStart && n.httpDeny:
		feature, err = impersonationhttp.NewStartStopDenyFeature(start, n.native, n.native, n.admin)
	case n.httpStart:
		feature, err = impersonationhttp.NewStartStopFeature(start, n.native)
	case n.httpDeny:
		feature, err = impersonationhttp.NewDenyFeature(impersonationhttp.DenyConfig{
			Network: network, TrustedOrigins: n.origins, OriginalCookieName: n.cookie,
			Native: n.native, Rate: n.admin, MaximumDuration: s.budget,
		})
	}
	if err != nil {
		return nil, err
	}
	ops := feature.Operations()
	if n.httpQuorum {
		quorum, err := impersonationhttp.NewQuorumFeature(impersonationhttp.QuorumConfig{
			Network: network, OriginalCookieName: n.cookie, Native: n.native, Rate: n.admin, MaximumDuration: s.budget,
		})
		if err != nil {
			return nil, err
		}
		ops = append(ops, quorum.Operations()...)
	}
	return ops, nil
}

func (s *Server) configurableImpersonationOperations(network identityhttp.NetworkConfig, n *impersonationState) ([]identityhttp.OperationDescriptor, error) {
	var ops []identityhttp.OperationDescriptor
	if n.httpStart {
		start, err := impersonationhttp.NewConfigurableStartFeature(impersonationhttp.StartConfig{
			Network: network, TrustedOrigins: n.origins, OriginalCookieName: n.cookie,
			Native: n.keyed, Rate: n.admin, MaximumDuration: s.budget,
		}, n.requiredApprovals)
		if err != nil {
			return nil, err
		}
		stop, err := impersonationhttp.NewConfigurableStopFeature(impersonationhttp.StopConfig{
			Network: network, TrustedOrigins: n.origins, OriginalCookieName: n.cookie,
			Native: n.native, MaximumDuration: s.budget,
		}, n.requiredApprovals)
		if err != nil {
			return nil, err
		}
		ops = append(ops, start.Operations()...)
		ops = append(ops, stop.Operations()...)
	}
	if n.httpDeny {
		deny, err := impersonationhttp.NewConfigurableDenyFeature(impersonationhttp.DenyConfig{
			Network: network, TrustedOrigins: n.origins, OriginalCookieName: n.cookie,
			Native: n.native, Rate: n.admin, MaximumDuration: s.budget,
		}, n.requiredApprovals)
		if err != nil {
			return nil, err
		}
		ops = append(ops, deny.Operations()...)
	}
	if n.httpQuorum {
		quorum, err := impersonationhttp.NewConfigurableQuorumReadFeature(impersonationhttp.QuorumConfig{
			Network: network, OriginalCookieName: n.cookie,
			Native: n.native, Rate: n.admin, MaximumDuration: s.budget,
		})
		if err != nil {
			return nil, err
		}
		ops = append(ops, quorum.Operations()...)
	}
	return ops, nil
}
