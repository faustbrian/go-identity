package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

type otpConsumerOwnerStub struct{ calls int }

func (o *otpConsumerOwnerStub) LockUserAnonymizeOTPConsumer(context.Context, pgx.Tx, UserAnonymizeCascadeScope, identity.CommandID) (string, error) {
	o.calls++
	return "challenge", nil
}

// Every malformed invocation is refused before any transaction work.
func TestRecoverUserAnonymizeOTPConsumerRejectsInvalidInvocation(t *testing.T) {
	original, _ := identity.NewCommandID()
	selection := UserAnonymizeConsumerSelection{ID: anonymizeOTPOwner, Contract: StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}, RetentionPolicyVersion: 1}
	bounded, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	owner := &otpConsumerOwnerStub{}
	var nilOwner *otpConsumerOwnerStub
	c := &Coordinator{}
	for name, call := range map[string]func() error{
		"nil coordinator": func() error {
			var none *Coordinator
			_, err := none.RecoverUserAnonymizeOTPConsumer(bounded, &unusedOTPConsumerTx{}, UserAnonymizeCascadeScope{}, original, selection, owner)
			return err
		},
		"nil tx": func() error {
			_, err := c.RecoverUserAnonymizeOTPConsumer(bounded, nil, UserAnonymizeCascadeScope{}, original, selection, owner)
			return err
		},
		"nil owner": func() error {
			_, err := c.RecoverUserAnonymizeOTPConsumer(bounded, &unusedOTPConsumerTx{}, UserAnonymizeCascadeScope{}, original, selection, nilOwner)
			return err
		},
		"unbounded context": func() error {
			_, err := c.RecoverUserAnonymizeOTPConsumer(context.Background(), &unusedOTPConsumerTx{}, UserAnonymizeCascadeScope{}, original, selection, owner)
			return err
		},
		"bad command": func() error {
			_, err := c.RecoverUserAnonymizeOTPConsumer(bounded, &unusedOTPConsumerTx{}, UserAnonymizeCascadeScope{}, "bad", selection, owner)
			return err
		},
		"other consumer": func() error {
			other := selection
			other.ID = "identity/mfa"
			_, err := c.RecoverUserAnonymizeOTPConsumer(bounded, &unusedOTPConsumerTx{}, UserAnonymizeCascadeScope{}, original, other, owner)
			return err
		},
		"no registry": func() error {
			_, err := c.RecoverUserAnonymizeOTPConsumer(bounded, &unusedOTPConsumerTx{}, UserAnonymizeCascadeScope{}, original, selection, owner)
			return err
		},
	} {
		var invalid identity.InvalidInputError
		if err := call(); !errors.As(err, &invalid) {
			t.Fatal("invalid OTP consumer recovery accepted", name, err)
		}
	}
	if owner.calls != 0 {
		t.Fatal("the owner was called for an invalid invocation")
	}
}

type unusedOTPConsumerTx struct{ pgx.Tx }
