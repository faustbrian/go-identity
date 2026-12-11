package phone_test

import (
	"context"
	"testing"

	"github.com/faustbrian/go-identity/phone"
	"github.com/nyaruka/phonenumbers/v2"
)

func TestNumberHistoricalProfileCoexistsWithCurrentUpstream(t *testing.T) {
	// The bundled libphonenumber v9.0.40 Benin VOIP example is 85751234
	// (country code 229). v9.0.44 removes that eight-digit range and example;
	// both revisions retain 0195123456 as the Benin mobile example. These are
	// metadata examples, not subscriber records or generated phone numbers.
	historicalRecord := phone.NumberRecord{
		E164: "+22985751234",
		Profile: phone.NumberProfile{
			ID:              "identity.phone.e164-ascii-v1.metadata-v9.0.40",
			Version:         1,
			MetadataVersion: "v9.0.40",
		},
	}
	policy, err := phone.NewNumberPolicy(phone.NumberPolicySpec{
		Profile:           historicalRecord.Profile,
		MaximumInputBytes: 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	before, err := policy.Restore(ctx, historicalRecord)
	if err != nil {
		t.Fatal("historical metadata example could not be restored:", err)
	}

	currentNumber, err := phonenumbers.Parse(historicalRecord.E164, "")
	if err != nil {
		t.Fatal("current upstream could not parse historical example:", err)
	}
	if phonenumbers.Format(currentNumber, phonenumbers.E164) != historicalRecord.E164 {
		t.Fatal("current upstream changed the historical example's canonical bytes")
	}
	if phonenumbers.IsValidNumber(currentNumber) {
		t.Fatal("current upstream unexpectedly accepts the retired Benin VOIP example")
	}
	currentMobile := phonenumbers.GetExampleNumberForTypeInRegion("BJ", phonenumbers.MOBILE)
	if currentMobile == nil || !phonenumbers.IsValidNumber(currentMobile) {
		t.Fatal("current upstream cannot validate its Benin mobile example")
	}
	if phonenumbers.Format(currentMobile, phonenumbers.E164) != "+2290195123456" {
		t.Fatal("current upstream returned a different Benin mobile example")
	}

	after, err := policy.Restore(ctx, historicalRecord)
	if err != nil || !after.Equal(before) {
		t.Fatal("current upstream use changed historical restoration")
	}
	canonical, err := policy.Canonicalize(ctx, historicalRecord.E164)
	if err != nil || !canonical.Equal(before) {
		t.Fatal("current upstream use changed historical canonicalization")
	}
	if record := mustRecord(t, after); record != historicalRecord {
		t.Fatal("historical restoration changed the persisted identifier or profile")
	}
}
