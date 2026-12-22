package reference

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	emailhttp "github.com/faustbrian/go-identity/http/email"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
)

// emailCurrentAddressPort forwards the storage-neutral HTTP stages to the
// selected keyed native owner. It owns no transaction, journal, retry or
// goroutine; native custody, CSRF, authority and recovery stay authoritative.
type emailCurrentAddressPort struct{ keyed *passwordpg.KeyedEmailManagementService }

var _ emailhttp.CurrentAddressChangeService = guardedEmailCurrentAddress{}

func (p *emailCurrentAddressPort) request(ctx context.Context, r emailhttp.CurrentAddressChangeRequest) (emailhttp.CurrentAddressChangeResult, error) {
	native := passwordpg.EmailManagementRequest{Primary: passwordpg.EmailPrimaryRequest{TenantID: r.TenantID, Session: r.Primary.Session, Proof: r.Primary.Proof, CSRFToken: r.Primary.CSRFToken, Caller: r.Caller.Clone()}, Address: r.NewAddress, CallbackURL: r.Callback.String(), Network: r.Network}
	out, err := p.keyed.CurrentAddressRequest(ctx, native, r.IdempotencyKey)
	result := emailhttp.CurrentAddressChangeResult{CommandID: out.CommandID, Outcome: out.Outcome, RetryAfter: out.RetryAfter}
	if err == nil && out.Outcome == identity.CommitOutcomeCommitted {
		result.CandidateID = out.CandidateID
	}
	return result, err
}

func (p *emailCurrentAddressPort) confirm(ctx context.Context, r emailhttp.CurrentAddressChangeConfirmation) (emailhttp.CurrentAddressChangeResult, error) {
	native := passwordpg.EmailCurrentAddressConfirmRequest{Primary: passwordpg.EmailPrimaryRequest{TenantID: r.TenantID, AddressID: r.CandidateID, Session: r.Primary.Session, Proof: r.Primary.Proof, CSRFToken: r.Primary.CSRFToken, Caller: r.Caller.Clone()}, Token: r.Token, Network: r.Network}
	out, err := p.keyed.CurrentAddressConfirm(ctx, native, r.IdempotencyKey)
	return emailhttp.CurrentAddressChangeResult{CommandID: out.CommandID, Outcome: out.Outcome, RetryAfter: out.RetryAfter}, err
}

// guardedEmailCurrentAddress runs every stage inside the graph lifetime and
// tenant guard, so a retained handler cannot outlive the composed graph.
type guardedEmailCurrentAddress struct{ state *storeState }

func (g guardedEmailCurrentAddress) enter(ctx context.Context, tenant identity.TenantID) (context.Context, *emailCurrentAddressPort, func(), error) {
	if g.state == nil {
		return nil, nil, nil, identity.InvalidInputError{Field: "reference_email_current_address"}
	}
	w, done, err := (composedPasswordReset{state: g.state}).enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if g.state.features == nil || g.state.features.email == nil || g.state.features.email.currentAddressRequests == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return w, g.state.features.email.currentAddressRequests, done, nil
}

// CurrentAddressChangeRequest issues only the old-address challenge.
func (g guardedEmailCurrentAddress) CurrentAddressChangeRequest(ctx context.Context, r emailhttp.CurrentAddressChangeRequest) (emailhttp.CurrentAddressChangeResult, error) {
	w, port, done, err := g.enter(ctx, r.TenantID)
	if err != nil {
		return emailhttp.CurrentAddressChangeResult{}, err
	}
	defer done()
	return port.request(w, r)
}

// CurrentAddressChangeConfirm consumes the challenge with pending attachment.
func (g guardedEmailCurrentAddress) CurrentAddressChangeConfirm(ctx context.Context, r emailhttp.CurrentAddressChangeConfirmation) (emailhttp.CurrentAddressChangeResult, error) {
	w, port, done, err := g.enter(ctx, r.TenantID)
	if err != nil {
		return emailhttp.CurrentAddressChangeResult{}, err
	}
	defer done()
	return port.confirm(w, r)
}

// EmailCurrentAddressChange returns the selected keyed old-address-confirmed
// change stages under this graph's lifetime guard. It is unavailable unless
// EmailConfiguration.CurrentAddress is selected. Promotion uses EmailChange.
func (f FeatureSet) EmailCurrentAddressChange() (emailhttp.CurrentAddressChangeService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_email_current_address"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.email == nil || s.features.email.currentAddressRequests == nil {
		return nil, identity.UnavailableError{}
	}
	return guardedEmailCurrentAddress{state: s}, nil
}

// Format redacts borrowed native custody.
func (emailCurrentAddressPort) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.emailCurrentAddressPort(redacted)"))
}

// Format redacts the borrowed graph state.
func (guardedEmailCurrentAddress) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.guardedEmailCurrentAddress(redacted)"))
}

// Format redacts the selected delivery endpoint and template.
func (EmailCurrentAddressConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.EmailCurrentAddressConfiguration(redacted)"))
}
