package anonymous_test

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/anonymous"
)

// TestSigninIngressRefusesUnboundedCallerFacts refuses each caller shape the
// ingress check bounds: subject kind, groups, attribute counts, names,
// missing values, oversized or invalid text, unsafe IP zones and oversized
// or invalid string sets.
func TestSigninIngressRefusesUnboundedCallerFacts(t *testing.T) {
	many := func() authorization.Attributes {
		out := authorization.Attributes{}
		for i := range 65 {
			out[authorization.AttributeName("a"+strconv.Itoa(i))] = authorization.BoolValue(true)
		}
		return out
	}
	set := make([]string, 65)
	for i := range set {
		set[i] = "v" + strconv.Itoa(i)
	}
	for name, change := range map[string]func(*authorization.Request){
		"unknown subject kind":   func(r *authorization.Request) { r.Subject.Kind = authorization.SubjectKind("robot") },
		"invisible group":        func(r *authorization.Request) { r.Subject.Groups = []authorization.SubjectID{"bad group"} },
		"65 attributes":          func(r *authorization.Request) { r.Attributes = many() },
		"invisible name":         func(r *authorization.Request) { r.Attributes = authorization.Attributes{"bad name": authorization.BoolValue(true)} },
		"missing value":          func(r *authorization.Request) { r.Attributes = authorization.Attributes{"empty": {}} },
		"oversized text":         func(r *authorization.Request) { r.Attributes = authorization.Attributes{"text": authorization.StringValue(strings.Repeat("a", 4097))} },
		"invalid UTF-8 text":     func(r *authorization.Request) { r.Attributes = authorization.Attributes{"text": authorization.StringValue("\xff")} },
		"unsafe IP zone":         func(r *authorization.Request) { r.Environment.Attributes = authorization.Attributes{"ip": authorization.IPValue(netip.MustParseAddr("fe80::1").WithZone("bad zone"))} },
		"65 set items":           func(r *authorization.Request) { r.Resource.Attributes = authorization.Attributes{"set": authorization.StringSetValue(set)} },
		"invalid UTF-8 set item": func(r *authorization.Request) { r.Subject.Attributes = authorization.Attributes{"set": authorization.StringSetValue([]string{"\xff"})} },
	} {
		r := signinRequest(t)
		change(&r.Caller.Request)
		if err := r.Validate(); !errors.Is(err, anonymous.ErrInvalidInput) {
			t.Fatal("an unbounded caller fact was admitted", name, err)
		}
	}
	r := signinRequest(t)
	r.Caller.Request.Attributes = authorization.Attributes{"ip": authorization.IPValue(netip.MustParseAddr("fe80::1").WithZone("en0")), "set": authorization.StringSetValue([]string{"a", "b"})}
	if err := r.Validate(); err != nil {
		t.Fatal("bounded caller facts were refused", err)
	}
}

// signinRecoveryQuery is the anonymous signin recovery correlation of the
// fixture's pre-auth flow for its public ingress caller.
func signinRecoveryQuery(t *testing.T, r anonymous.SigninRequest) identity.RecoveryQuery {
	t.Helper()
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return identity.RecoveryQuery{CommandID: command, TenantID: r.TenantID, AnonymousFlowID: string(r.PreAuthID), ActorID: identity.ActorID(r.Caller.Request.Subject.ID), ActorKind: r.Caller.Request.Subject.Kind, OperationID: "identity.anonymous.signin"}
}

// TestSigninRecoveryRefusesMalformedFlowActorAndCookie refuses a malformed
// flow, an unknown actor kind and a cookie that is not a session token.
func TestSigninRecoveryRefusesMalformedFlowActorAndCookie(t *testing.T) {
	r := signinRequest(t)
	q := signinRecoveryQuery(t, r)
	if _, err := anonymous.NewSigninRecovery(q, "not-a-flow"); !errors.Is(err, anonymous.ErrInvalidInput) {
		t.Fatal("a malformed flow was admitted", err)
	}
	kind := q
	kind.ActorKind = authorization.SubjectKind("robot")
	if _, err := anonymous.NewSigninRecovery(kind, r.PreAuthID); !errors.Is(err, anonymous.ErrInvalidInput) {
		t.Fatal("an unknown actor kind was admitted", err)
	}
	recovery, err := anonymous.NewSigninRecovery(q, r.PreAuthID)
	if err != nil {
		t.Fatal(err)
	}
	request := anonymous.SigninRecoveryRequest{Recovery: recovery, Cookie: r.Cookie, Caller: r.Caller, Origin: r.Origin, Network: r.Network, Device: r.Device}
	if err := request.Validate(); err != nil {
		t.Fatal("the original recovery was refused", err)
	}
	request.Cookie = auth.NewBearerCredential("not a session token")
	if err := request.Validate(); !errors.Is(err, anonymous.ErrInvalidInput) {
		t.Fatal("a non-token cookie was admitted", err)
	}
}

// TestZeroSubjectIsNeverActive refuses an unconstructed subject.
func TestZeroSubjectIsNeverActive(t *testing.T) {
	if err := (anonymous.AnonymousSubject{}).RequireActive("tenant", time.Now().UTC()); !errors.Is(err, anonymous.ErrInvalidInput) {
		t.Fatal("an unconstructed subject was active")
	}
}

// TestUpgradeRefusesAnInvalidPlanAndProof refuses a zero merge plan and a
// target proof that cannot be a proof.
func TestUpgradeRefusesAnInvalidPlanAndProof(t *testing.T) {
	r := upgradeRequest(t)
	r.Plan = anonymous.MergePlan{}
	if err := r.Validate(); !errors.Is(err, anonymous.ErrInvalidInput) {
		t.Fatal("a zero merge plan was admitted", err)
	}
	r = upgradeRequest(t)
	r.TargetProof.Proof.ExpiresAt = r.TargetProof.Proof.IssuedAt.Add(-time.Second)
	if err := r.Validate(); !errors.Is(err, anonymous.ErrInvalidInput) {
		t.Fatal("a proof that expires before issue was admitted", err)
	}
}

// TestUpgradeRecoveryRefusesMalformedCommandsAndRecord refuses malformed
// preparation and recovery commands and a non-subject source record.
func TestUpgradeRecoveryRefusesMalformedCommandsAndRecord(t *testing.T) {
	r := upgradeRequest(t)
	a, _ := identity.NewCommandID()
	b, _ := identity.NewCommandID()
	source, _ := r.Plan.Source.Record()
	preparation := identity.RecoveryQuery{CommandID: a, TenantID: r.TenantID, UserID: identity.UserID(r.Plan.Target), ActorID: identity.ActorID(r.Plan.Target), ActorKind: authorization.SubjectUser, OperationID: "identity.anonymous.upgrade"}
	protected := preparation
	protected.CommandID, protected.RecordID = b, string(source.UserID)
	valid := anonymous.UpgradeRecoveryRequest{Preparation: preparation, Recovery: protected, TargetSession: r.TargetSession, TargetCSRF: r.TargetCSRF, Guest: r.Guest, GuestCSRF: r.GuestCSRF, Origin: r.Origin, Network: r.Network, Device: r.Device}
	if err := valid.Validate(); err != nil {
		t.Fatal("the original pair was refused", err)
	}
	for name, change := range map[string]func(*anonymous.UpgradeRecoveryRequest){
		"malformed preparation": func(r *anonymous.UpgradeRecoveryRequest) { r.Preparation.CommandID = "short" },
		"malformed recovery":    func(r *anonymous.UpgradeRecoveryRequest) { r.Recovery.CommandID = "short" },
		"non-subject record":    func(r *anonymous.UpgradeRecoveryRequest) { r.Recovery.RecordID = "not-a-subject" },
	} {
		changed := valid
		change(&changed)
		if err := changed.Validate(); !errors.Is(err, anonymous.ErrInvalidInput) {
			t.Fatal("a malformed upgrade recovery was admitted", name, err)
		}
	}
}

// TestUpgradeNotificationHookErrorAfterCancellationKeepsTheContextError
// returns the caller's cancellation, not the hook failure, when the hook
// fails after the context was cancelled; the commit is unchanged.
func TestUpgradeNotificationHookErrorAfterCancellationKeepsTheContextError(t *testing.T) {
	r := notificationRequest(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n, err := anonymous.NewUpgradeNotifier(upgradeRecoveryFunc(func(context.Context, anonymous.UpgradeRecoveryRequest) (anonymous.UpgradeResult, error) {
		return recoveredUpgrade(r), nil
	}), func(context.Context, anonymous.UpgradeRecord) error {
		cancel()
		return errors.New("synthetic hook failure")
	}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	out, err := n.NotifyUpgrade(ctx, r)
	if !errors.Is(err, context.Canceled) || out.Outcome != identity.CommitOutcomeCommitted || out.Notified || out.Record.CommandID != r.Recovery.CommandID {
		t.Fatal("a cancelled hook failure changed the outcome", err)
	}
}

// TestUpgradePlanRefusesSegmentEndingInPunctuation refuses a conflict field
// whose segment ends in - or _ before a dot.
func TestUpgradePlanRefusesSegmentEndingInPunctuation(t *testing.T) {
	for _, field := range []string{"profile-.name", "profile_.name"} {
		p := upgradePlanFixture(t)
		p.Conflicts[0].Field = field
		if _, err := p.Validated(); !errors.Is(err, anonymous.ErrInvalidInput) {
			t.Fatal("a segment ending in punctuation was admitted", field)
		}
	}
}
