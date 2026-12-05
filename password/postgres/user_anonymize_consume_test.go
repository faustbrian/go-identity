package passwordpostgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestUserAnonymizePasswordConsumptionClosedWorkDenies(t *testing.T) {
	command := anonymizeVerificationCommand(t, anonymizeVerificationSpec())
	record := originalReauthenticationFixture(t)
	retained := EmailPrimaryAdmission{custody: func() emailPrimaryCustody {
		return emailPrimaryCustody{record: record}
	}}
	for name, admission := range map[string]UserAnonymizePrimaryAdmission{
		"zero admission":     {},
		"missing custody":    {original: command},
		"untyped original":   {primary: retained},
		"closed native work": {original: command, primary: retained},
	} {
		t.Run(name, func(t *testing.T) {
			if err := admission.ConsumeUserAnonymizePassword(context.Background(), kernel.UserAnonymizePasswordWork{}); err == nil {
				t.Fatal("missing native Work or original authentication custody admitted password consumption")
			}
		})
	}
	admission := UserAnonymizePrimaryAdmission{original: command, primary: retained}
	if err := admission.ConsumeUserAnonymizePassword(nil, kernel.UserAnonymizePasswordWork{}); err == nil {
		t.Fatal("nil context admitted password consumption")
	}

	self := anonymizeVerificationSpec()
	self.Binding.UserID = identity.UserID(self.Binding.ActorID)
	admission.original = anonymizeVerificationCommand(t, self)
	if err := admission.ConsumeUserAnonymizePassword(context.Background(), kernel.UserAnonymizePasswordWork{}); err == nil {
		t.Fatal("self-target intent admitted administrative password consumption")
	}
}
