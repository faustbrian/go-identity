package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

func (p *Contributor) validInitiatingRequest(r sendInitiatingRequest) bool {
	if p.phoneSignup == nil {
		return r.valid()
	}
	if r.userID != "" || r.addressID != "" || r.addressVersion != 0 || r.flowKind != otp.FlowAuthorizationPreAuthTransaction ||
		r.purpose != otp.PurposePhoneVerification || r.channel != otp.ChannelSMS || r.target != "identity.phone.verify" ||
		!initiationText(r.device, 128) {
		return false
	}
	if _, err := identity.ParsePreAuthTransactionID(r.flowID); err != nil {
		return false
	}
	if _, err := otp.NewDestinationInput(r.destination.Value()); err != nil {
		return false
	}
	address, err := netip.ParseAddr(r.network)
	return err == nil && address.Zone() == "" && address.String() == r.network
}

// Freeze only actual primary input. The public entry has already authenticated
// the submitted cookie before key resolution. Restoration authenticates it
// again before risk and generation; no callback receives or fabricates a user.
func (p *Contributor) preparePhoneSignupInitiation(ctx context.Context, aad envelope.Context, b identity.CommandBinding, r sendInitiatingRequest) ([]byte, error) {
	if p.phoneSignup == nil || !p.validInitiatingRequest(r) || !phoneSignupSendBinding(b) {
		return nil, ErrInvalidCommand
	}
	original, err := sessionpg.ReadPreAuth(ctx, p.initiation.pool.Raw(), p.preauth.config, b.TenantID, identity.PreAuthTransactionID(r.flowID))
	if err != nil {
		return nil, err
	}
	var at time.Time
	if err := p.initiation.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		return nil, custodyFailure(ctx)
	}
	at = at.UTC().Truncate(time.Microsecond)
	flow, _, err := p.phoneSignup.profile.checkOriginalTarget(ctx, b.TenantID, identity.PreAuthTransactionID(r.flowID), b.PolicyVersion, r.destination, original, at)
	if err != nil {
		return nil, err
	}
	// This is the first directory access, after exact number/flow commitment.
	authority, err := p.readInitiatingAuthority(ctx, b)
	if err != nil {
		return nil, err
	}
	continuation, err := otp.NewPhoneSignupContinuation(otp.DigestScopeSpec{TenantID: string(b.TenantID), Purpose: otp.PurposePhoneVerification,
		Channel: otp.ChannelSMS, Destination: r.destination, ChallengeID: string(b.CommandID), TargetID: "identity.phone.verify",
		PolicyVersion: b.PolicyVersion, Generation: 1}, original, flow.Binding.Intent.Remember)
	if err != nil {
		return nil, ErrInvalidCommand
	}
	policy, _, _ := p.send.policy.Bindings()
	expiresAt := at.Add(policy.TTL)
	if flow.Binding.ExpiresAt.Before(expiresAt) {
		expiresAt = flow.Binding.ExpiresAt.UTC().Truncate(time.Microsecond)
	}
	request := sendRequestRecord{continuation: continuation, policy: p.send.policy, authority: authority, issuedAt: at, expiresAt: expiresAt}
	mac := hmac.New(sha256.New, p.initiation.config.identifierKey[:])
	frame := []byte("identity-otp-initiating-identifier-v1\x00")
	for _, value := range []string{string(b.TenantID), string(r.channel), r.destination.Value()} {
		frame = appendAuthorityText(frame, value)
	}
	_, _ = mac.Write(frame)
	clear(frame)
	dimensions := sendInitiationRisk{network: r.network, device: r.device, identifierDigest: hex.EncodeToString(mac.Sum(nil))}
	return p.sealSendInitiationRecord(ctx, aad, request, b, dimensions, false)
}

func (p *Contributor) phoneSignupNumberIntent(ctx context.Context, command identity.Command, record sendRequestRecord) (kernel.PhoneSignupNumberIntent, error) {
	if p.phoneSignup == nil {
		return kernel.PhoneSignupNumberIntent{}, ErrInvalidCommand
	}
	spec, ok := command.Feature()
	cookie, possession := command.PreAuthCookie()
	original, selected := phoneSignupContinuation(record.continuation)
	if !ok || !possession || !selected {
		return kernel.PhoneSignupNumberIntent{}, ErrInvalidCommand
	}
	expected, _ := record.continuation.Bindings()
	prepared, err := p.phoneSignup.profile.prepareOriginal(ctx, spec.Binding, expected.Scope.Destination, original, cookie, record.issuedAt)
	if err != nil {
		return kernel.PhoneSignupNumberIntent{}, err
	}
	state := prepared.state()
	actual, _ := state.continuation.Bindings()
	if actual.Scope != expected.Scope || actual.RememberPolicy != expected.RememberPolicy || !state.expiresAt.Equal(record.expiresAt) {
		return kernel.PhoneSignupNumberIntent{}, ErrInvalidCommand
	}
	number, err := state.number.Record()
	if err != nil {
		return kernel.PhoneSignupNumberIntent{}, ErrInvalidCommand
	}
	flow, _ := original.Bindings()
	key := p.phoneSignup.profile.read().identifierKey
	commitment, err := phone.SignupIdentifierBinding(state.number, spec.Binding.TenantID, key[:])
	if err != nil {
		return kernel.PhoneSignupNumberIntent{}, ErrInvalidCommand
	}
	return kernel.PhoneSignupNumberIntent{TenantID: spec.Binding.TenantID, AnonymousFlowID: flow.Binding.ID,
		CanonicalNumber: number.E164, NormalizationProfile: number.Profile.ID, NormalizationVersion: number.Profile.Version,
		OriginalIdentifierBinding: flow.Binding.Intent.IdentifierBinding,
		NumberIdentifierBinding:   commitment}, nil
}
