package postgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// Decoy custody authenticates for the counted attempt only, where it is
// always charged as a denial; every session phase refuses it, and session
// custody is never mistaken for a decoy.
func TestSigninDecoyCustodyOnlyEverDenies(t *testing.T) {
	c, attempt, spec, cookie, original, record := signinMappingFixture(t)
	command, plan, err := c.mapSigninDecoyCommand(context.Background(), attempt, 3, spec, cookie, original.challenge, original.authority)
	if err != nil {
		t.Fatal("decoy consuming intent rejected", err)
	}
	restarted, err := NewAttemptCodec(codecConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.restoreSigninDecoy(command, plan); err != nil {
		t.Fatal("decoy custody did not authenticate after restart", err)
	}
	for _, knownEmpty := range []bool{false, true} {
		owner := &Contributor{codec: restarted, signin: &signinProfile{knownEmptyFactors: knownEmpty}}
		user, version, phoneMFA, denied, err := owner.countedSigninFactors(context.Background(), command, plan)
		if err != nil || !denied || user != "" || version != 0 || phoneMFA {
			t.Fatal("a decoy attempt was not forced to a charged denial", err, denied)
		}
		if _, _, _, err := owner.signinFactors(command, plan); err == nil {
			t.Fatal("decoy custody reached reservation")
		}
	}
	if _, _, err := restarted.restoreSignin(command, plan); err == nil {
		t.Fatal("decoy custody restored a session")
	}
	frozen, _ := command.Feature()
	codeFree, err := identity.NewFeatureCommand(frozen)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.restoreSigninDecoy(codeFree, plan); err == nil {
		t.Fatal("decoy custody authenticated without the submitted code")
	}
	if _, _, _, err := restarted.restoreSigninCustody(codeFree, plan, false); err == nil {
		t.Fatal("decoy custody reached a protected session phase")
	}
	// Relabeling decoy custody as session custody fails its separate AAD and
	// prefix; adding any session field to decoy custody is refused.
	relabeled := frozen
	relabeled.Fields = append([]identity.FeatureField(nil), frozen.Fields...)
	for i := range relabeled.Fields {
		if relabeled.Fields[i].Name == signinDecoyField {
			relabeled.Fields[i].Name = "signin.custody"
		}
	}
	code, _ := command.OneTimeCode()
	if foreign, err := identity.NewFeatureOneTimeCodePreAuthCommand(relabeled, code, cookie); err != nil {
		t.Fatal(err)
	} else if _, _, err := restarted.restoreSignin(foreign, plan); err == nil {
		t.Fatal("relabeled decoy custody restored a session")
	}
	session, sessionPlan, err := c.mapSigninCommand(context.Background(), attempt, 3, spec, cookie, original, record)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.restoreSigninDecoy(session, sessionPlan); err == nil {
		t.Fatal("session custody authenticated as a decoy")
	}
	sessionSpec, _ := session.Feature()
	mixed := frozen
	mixed.Fields = append(append([]identity.FeatureField(nil), frozen.Fields...), sessionSpec.Fields...)
	if foreign, err := identity.NewFeatureOneTimeCodePreAuthCommand(mixed, code, cookie); err == nil {
		if err := restarted.restoreSigninDecoy(foreign, plan); err == nil {
			t.Fatal("decoy custody carrying session fields authenticated")
		}
	}
	userBound := spec
	userBound.Binding.UserID = "recipient"
	if _, _, err := c.mapSigninDecoyCommand(context.Background(), attempt, 3, userBound, cookie, original.challenge, original.authority); err == nil {
		t.Fatal("a user-bound decoy signin was mapped")
	}
	if _, _, err := c.mapSigninDecoyCommand(context.Background(), attempt, 4, spec, cookie, original.challenge, original.authority); err == nil {
		t.Fatal("a decoy signin under another digest key version was mapped")
	}
}
