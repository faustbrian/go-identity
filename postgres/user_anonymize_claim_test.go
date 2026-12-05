package postgres

import (
	"bytes"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeClaimBindsOpaqueOriginalProof(t *testing.T) {
	command, err := identity.NewUserAnonymizeCommand(anonymizationProofIntent())
	if err != nil {
		t.Fatal(err)
	}
	key, proof := [32]byte{7}, [32]byte{31}
	plain, err := prepareClaim(command, key)
	if err != nil {
		t.Fatal(err)
	}
	first, err := prepareUserAnonymizeClaim(command, proof, key)
	if err != nil {
		t.Fatal(err)
	}
	reread, err := prepareUserAnonymizeClaim(command, proof, key)
	if err != nil || !bytes.Equal(first.canonical, reread.canonical) || !bytes.Equal(plain.safeFields, first.safeFields) {
		t.Fatal("same proof changed the original identity or public scope", err)
	}
	if bytes.Equal(plain.canonical, first.canonical) || bytes.Contains(first.canonical, proof[:]) || bytes.Contains(first.safeFields, proof[:]) {
		t.Fatal("claim reused unproven intent or retained unkeyed proof material")
	}
	second, err := prepareUserAnonymizeClaim(command, [32]byte{32}, key)
	if err != nil || bytes.Equal(first.canonical, second.canonical) {
		t.Fatal("changed proof kept the original claim", err)
	}
	for _, candidate := range []struct {
		command identity.Command
		proof   [32]byte
	}{
		{command, [32]byte{}}, {identity.Command{}, proof}, {codecCreation(t, nil), proof},
	} {
		if q, err := prepareUserAnonymizeClaim(candidate.command, candidate.proof, key); err == nil || len(q.canonical) != 0 {
			t.Fatal("missing proof or foreign operation received an anonymization claim")
		}
	}
}
