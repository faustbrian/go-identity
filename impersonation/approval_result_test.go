package impersonation_test

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/impersonation"
)

func TestApprovalResultProjectsAnExactQuorumPrefix(t *testing.T) {
	grant := quorumPendingGrant(t, 2)
	first := impersonation.QuorumApproval{ApproverID: "first-reviewer", DecidedAt: grant.RequestedAt().Add(time.Second)}
	second := impersonation.QuorumApproval{ApproverID: "second-reviewer", DecidedAt: grant.RequestedAt().Add(2 * time.Second)}
	decisions := []impersonation.QuorumApproval{first, second}
	partial, err := impersonation.NewApprovalQuorum(grant, decisions[:1])
	if err != nil || partial.GrantID != grant.ID() || partial.RequiredApprovals != 2 || partial.Status != impersonation.StatusPendingApproval ||
		partial.Version != 2 || !reflect.DeepEqual(partial.Approvals, []impersonation.QuorumApproval{first}) {
		t.Fatal("first decision did not return the exact pending quorum", err)
	}
	complete, err := impersonation.NewApprovalQuorum(grant, decisions)
	result := impersonation.ApproveResult{Quorum: complete}
	if err != nil || result.Quorum.Status != impersonation.StatusApproved || result.Quorum.Version != 3 || !reflect.DeepEqual(result.Quorum.Approvals, decisions) {
		t.Fatal("the second decision did not produce the exact approved quorum", err)
	}
	decisions[0] = second
	if partial.Approvals[0] != first || complete.Approvals[0] != first {
		t.Fatal("result aliases caller or an earlier prefix")
	}
	for _, invalid := range [][]impersonation.QuorumApproval{
		nil,
		{first, first},
		{{ApproverID: grant.Request().Actor().User(), DecidedAt: first.DecidedAt}},
		{{ApproverID: "late-reviewer", DecidedAt: grant.ExpiresAt()}},
	} {
		if result, err := impersonation.NewApprovalQuorum(grant, invalid); !errors.Is(err, impersonation.ErrInvalidInput) || !reflect.DeepEqual(result, impersonation.QuorumResult{}) {
			t.Fatal("invalid approval metadata produced a quorum", err)
		}
	}
}
