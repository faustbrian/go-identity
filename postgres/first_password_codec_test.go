package postgres

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"testing"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	primitive "github.com/faustbrian/go-password/v2"
)

func firstPasswordCodecSpec() identity.FeatureCommandSpec {
	s := featureCodecSpec()
	s.Operation = identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.set", SchemaID: "password-set", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectUser, RecordRequirement: identity.FeatureRecordRequired}
	s.Binding.OperationID, s.Binding.SchemaID, s.Binding.RecordID = s.Operation.OperationID, s.Operation.SchemaID, "first-password-flow"
	s.Binding.ActorID = identity.ActorID(s.Binding.UserID)
	return s
}

func firstPasswordCodecHash(t *testing.T, changed bool) primitive.EncodedHash {
	t.Helper()
	encoded := "$argon2id$v=19$m=8,t=1,p=1$c3ludGhldGljLXNhbHQ$c3ludGhldGljLWRpZ2VzdC1vbmx5"
	if changed {
		encoded = "$argon2id$v=19$m=8,t=1,p=1$c3ludGhldGljLXNhbHQ$b3RoZXItc3ludGhldGljLWRpZ2VzdA"
	}
	hash, err := primitive.ParseEncodedHash(encoded, primitive.Limits{EncodedHashBytes: 16384, MemoryKiB: 8, Argon2Time: 1, Parallelism: 1, SaltBytes: 64, OutputBytes: 64})
	if err != nil {
		t.Fatal("verifier fixture", err)
	}
	return hash
}

func firstPasswordCodecCommand(t *testing.T, spec identity.FeatureCommandSpec, hash primitive.EncodedHash, code string, bearer byte) identity.Command {
	t.Helper()
	value, err := auth.NewOneTimeCode(code)
	if err != nil {
		t.Fatal("OTP fixture", err)
	}
	token := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{bearer}, 32))
	command, err := identity.NewFeaturePasswordFirstSetCommand(spec, hash, value, bearerauth.NewBearerCredential(token))
	if err != nil {
		t.Fatal("first-password fixture", err)
	}
	return command
}

func TestFirstPasswordCodecBindsEveryOriginalCustodyValue(t *testing.T) {
	spec, key := firstPasswordCodecSpec(), [32]byte{1}
	hash := firstPasswordCodecHash(t, false)
	original := firstPasswordCodecCommand(t, spec, hash, "193847", 17)
	claim, err := prepareClaim(original, key)
	if err != nil {
		t.Fatal("joint first-password custody cannot be fingerprinted", err)
	}
	if claim.source == nil || claim.feature == nil || *claim.feature != spec.Operation || claim.commandID != spec.Binding.CommandID || claim.purpose != spec.Binding.OperationID || claim.tenant != spec.Binding.TenantID {
		t.Fatal("first-password metadata or original command was lost")
	}
	if !bytes.Equal(claim.safeFields, commandSafeFields(spec.Binding, &spec.Operation)) {
		t.Fatal("custody entered safe collision scope")
	}
	for name, changed := range map[string]identity.Command{
		"hash":   firstPasswordCodecCommand(t, spec, firstPasswordCodecHash(t, true), "193847", 17),
		"code":   firstPasswordCodecCommand(t, spec, hash, "293847", 17),
		"bearer": firstPasswordCodecCommand(t, spec, hash, "193847", 18),
	} {
		t.Run(name, func(t *testing.T) {
			other, err := prepareClaim(changed, key)
			if err != nil || bytes.Equal(claim.canonical, other.canonical) || !bytes.Equal(claim.safeFields, other.safeFields) {
				t.Fatal("changed custody reused original intent or changed safe scope", err)
			}
		})
	}
	rotated, err := prepareClaim(original, [32]byte{2})
	if err != nil || rotated.source == nil || bytes.Equal(claim.canonical, rotated.canonical) || !bytes.Equal(claim.safeFields, rotated.safeFields) {
		t.Fatal("key rotation failed to rebind custody without changing scope", err)
	}
	retained, err := prepareClaim(*rotated.source, key)
	if err != nil || !bytes.Equal(retained.canonical, claim.canonical) {
		t.Fatal("retained-key replay lost original custody", err)
	}
	metadata, selected := commandFeature(original)
	if !selected || metadata.Binding != spec.Binding || metadata.Operation != spec.Operation {
		t.Fatal("dedicated first-password metadata dispatcher lost scope")
	}
	metadata.Fields[1].Value.Text = "mutated-projection"
	again, err := prepareClaim(original, key)
	if err != nil || !bytes.Equal(again.canonical, claim.canonical) {
		t.Fatal("read-only projection changed original command intent", err)
	}
}

func TestFirstPasswordCodecUsesSeparateKeyedDomainsWithoutRawCustody(t *testing.T) {
	key, hash := [32]byte{1}, firstPasswordCodecHash(t, false)
	command := firstPasswordCodecCommand(t, firstPasswordCodecSpec(), hash, "193847", 17)
	claim, err := prepareClaim(command, key)
	if err != nil {
		t.Fatal("joint first-password custody cannot be fingerprinted", err)
	}
	_, code, bearer, _ := command.PasswordFirstSetCustody()
	for path, value := range map[string]string{
		"password-first-set-hash":    hash.String(),
		"password-first-set-session": bearer.Token(),
	} {
		mac := hmac.New(sha256.New, key[:])
		mac.Write([]byte("identity-command-secret-v1"))
		mac.Write(binary.BigEndian.AppendUint32(nil, uint32(len(path))))
		mac.Write([]byte(path))
		mac.Write(binary.BigEndian.AppendUint64(nil, uint64(len(value))))
		mac.Write([]byte(value))
		if !bytes.Contains(claim.canonical, mac.Sum(nil)) {
			t.Fatal("first-password keyed intent framing changed")
		}
	}
	digest, err := code.CommandDigest(key, "password-first-set-code")
	if err != nil || !bytes.Contains(claim.canonical, digest[:]) {
		t.Fatal("original OTP was omitted or relabelled")
	}
	for _, otherDomain := range []string{"one-time-code", "phone-password-reset-phone-code", "password-first-set-session", "password-first-set-hash"} {
		digest, err := code.CommandDigest(key, otherDomain)
		if err != nil || bytes.Contains(claim.canonical, digest[:]) {
			t.Fatal("first-password code reused another custody domain")
		}
	}
	for _, private := range []string{hash.String(), bearer.Token(), "193847", "synthetic-private-context", "synthetic-binary-metadata"} {
		if bytes.Contains(claim.canonical, []byte(private)) || bytes.Contains(claim.safeFields, []byte(private)) {
			t.Fatal("raw custody or private scalar entered command storage")
		}
	}
	for _, value := range []string{hash.String(), bearer.Token(), "193847"} {
		if bytes.Contains([]byte(fmt.Sprintf("%v %#v", command, command)), []byte(value)) {
			t.Fatal("command formatting exposed first-password custody")
		}
	}
}

func TestFirstPasswordCodecRejectsZeroAndCustodyFreeLegacyVariants(t *testing.T) {
	spec := firstPasswordCodecSpec()
	plain := featureCodecCommand(t, spec)
	hashOnly, err := identity.NewFeaturePasswordHashCommand(spec, "synthetic-verifier")
	if err == nil || hashOnly != (identity.Command{}) {
		t.Fatal("hash-only legacy constructor admitted first-password custody")
	}
	code, _ := auth.NewOneTimeCode("193847")
	codeOnly, err := identity.NewFeatureOneTimeCodeCommand(spec, code)
	if err != nil {
		t.Fatal("legacy fixture", err)
	}
	for name, command := range map[string]identity.Command{"zero": {}, "scalar": plain, "hash-only": hashOnly, "code-only": codeOnly} {
		t.Run(name, func(t *testing.T) {
			if _, ok := commandFeature(command); ok {
				t.Fatal("custody-free first-password metadata was selected")
			}
			claim, err := prepareClaim(command, [32]byte{1})
			if err == nil || claim.source != nil || len(claim.canonical) != 0 || len(claim.safeFields) != 0 {
				t.Fatal("unsupported command produced reusable first-password intent")
			}
		})
	}
	command := firstPasswordCodecCommand(t, spec, firstPasswordCodecHash(t, false), "193847", 17)
	if _, err := prepareClaim(command, [32]byte{}); err == nil {
		t.Fatal("zero fingerprint key retained first-password custody")
	}
}

func TestFirstPasswordCodecPreservesLegacyCanonicalDigests(t *testing.T) {
	key := [32]byte{1}
	change := passwordHashCodecSpec(t)
	hashOnly, err := identity.NewFeaturePasswordHashCommand(change, "$synthetic$private-verifier")
	if err != nil {
		t.Fatal(err)
	}
	for name, fixture := range map[string]struct {
		command identity.Command
		digest  string
	}{
		"creation":        {codecCreation(t, nil), "64955e8f6b88cf589db94bbca9d8dde461c59efc787f9b177e67108a45984015"},
		"scalar-feature":  {featureCodecCommand(t, featureCodecSpec()), "a5a75b9b6aa04cde7f64ce27abc211c572617ce2c1cd2284074e8248253c91d2"},
		"password-hash":   {hashOnly, "ae58ab8340424090729d2771b850ec60ab47b6e3b7a7365839078629f42869bd"},
		"password-change": {passwordChangeCodecCommand(t, change, "$synthetic$private-verifier", base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)), passwordChangeCodecProof(change)), "f4b33eb1de939ac6e8428b6f2d2f64b61cff1c43528d8b2c492da522082c896c"},
	} {
		t.Run(name, func(t *testing.T) {
			claim, err := prepareClaim(fixture.command, key)
			if err != nil {
				t.Fatal("legacy command no longer encoded", err)
			}
			if fmt.Sprintf("%x", sha256.Sum256(claim.canonical)) != fixture.digest {
				t.Errorf("legacy canonical digest: %x", sha256.Sum256(claim.canonical))
			}
		})
	}
}
