package passwordpostgres

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// consumptionComposition builds one native password history from a fixed
// predecessor and an ordered list of stacked consumption suffixes.
func consumptionComposition(base string, suffixes ...string) migrations.Source {
	var source migrations.Source = ActionReauthenticationMigrationSource{Base: EmailReauthenticationMigrationSource{}, Version: 70}
	switch base {
	case "lifecycle":
		source = OrganizationLifecycleReauthenticationMigrationSource{Base: source, Version: 120}
	case "anonymous":
		source = AnonymousUpgradeReauthenticationMigrationSource{Base: source, Version: 120}
	case "passkey":
		source = PasskeyReauthenticationMigrationSource{Base: source, Version: 120}
	}
	version := migrations.Version(200)
	for _, suffix := range suffixes {
		add, validate, cutover := version, version+1, version+2
		switch suffix {
		case "deletion":
			source = OrganizationDeletionReauthenticationMigrationSource{Base: source, AddVersion: add, ValidateVersion: validate, CutoverVersion: cutover}
		case "anonymize":
			source = UserAnonymizeConsumptionMigrationSource{Base: source, AddVersion: add, ValidateVersion: validate, CutoverVersion: cutover}
		case "self-deletion":
			source = DeletionConsumptionMigrationSource{Base: source, AddVersion: add, ValidateVersion: validate, CutoverVersion: cutover}
		case "material":
			source = UserAnonymizeMaterialMigrationSource{Base: source, AddVersion: add, ValidateVersion: validate, CutoverVersion: cutover}
		}
		version += 10
	}
	return source
}

func historyDigest(t *testing.T, source migrations.Source) (string, []migrations.Migration) {
	t.Helper()
	history, err := source.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	for _, step := range history {
		fmt.Fprintf(h, "%d %s %x\n", step.Version(), step.Name(), step.Checksum())
	}
	return hex.EncodeToString(h.Sum(nil)), history
}

// Every combination of a published predecessor (none, lifecycle, anonymous
// upgrade, passkey) and stacked suffixes that loaded before the composition
// gap closed, including Reference's passkey+anonymize+material shape. Their
// bytes must not change; the digests were computed on main 1a0bffb9.
func TestPublishedConsumptionHistoriesAreUnchanged(t *testing.T) {
	for name, want := range publishedConsumptionDigests {
		parts := strings.Split(name, "+")
		got, _ := historyDigest(t, consumptionComposition(parts[0], parts[1:]...))
		if got != want {
			t.Fatal("a published consumption history changed", name)
		}
	}
}

var publishedConsumptionDigests = map[string]string{
	"none":                                  "812240edb5c650aba282cbd943bfc60edbeca626a3b4775c4091137f385836c9",
	"none+anonymize":                        "843c7f6390bfb123532ccb235a027a058a15e07620cb3a88ddba7153b977b489",
	"none+self-deletion":                    "a87c8254891f301f48d037765002074cd46af2c1fdac6f4a49ad2618759c1633",
	"none+anonymize+material":               "ce79c7e9d7a7dbb8002d0cf52b48b1de81589df612a8ba747e18712d1dc77c21",
	"none+anonymize+self-deletion":          "f6a9ae94f52c04b57cb12e4c284dfb846b3c08fdd48d204587e1e900e5c30108",
	"none+self-deletion+anonymize":          "ea2b7ff71f1ee68e561a0e6002f5a31fb186a29a6f652334d29eb384677de589",
	"lifecycle":                             "47238dd0b60575d82a79b941bf2088990a65928a97b26964cae5332a82e4da6f",
	"lifecycle+deletion":                    "028f9312dfa46b2d345913c4f8d75280f13e359e9962f7dde15ab89e1f7ffc49",
	"lifecycle+anonymize":                   "762597088fc86a8e3b61f4817cf349149a6b1625ca084fd4359c5122f740940b",
	"lifecycle+self-deletion":               "96eb231c3a720f8d6af9610fab3ad70743a59502335c31b1b3346a2385a386d3",
	"lifecycle+anonymize+material":          "7173e2698b475ffcae371cb40ab0d54adae51356cb8cee14f9070e262745c5f3",
	"lifecycle+anonymize+deletion":          "58e10615c4a2f0bf8e9457fb06e6c63d5ed8e4917996ecd830c3bd772a9c5b9a",
	"lifecycle+anonymize+material+deletion": "58550e46d3256359fa048ac6192f88530db8d870f3cbf618d4684c6d8c872163",
	"lifecycle+anonymize+self-deletion":     "a1b3c112b03f0c6b2638f9deaee81fe6b90981517ae54ab35737d0e5c625960d",
	"lifecycle+self-deletion+anonymize":     "35e68311d584a5c4e40e864ae5e958dd97d716a741f3b4cf75b1bed5cc65511f",
	"anonymous":                             "b291c4f1def4ca48bc56dfa4829acb5bf2b25a32e0dde0587519b3377a582dae",
	"anonymous+anonymize":                   "846bceb2f8215c41a4a8043d1cf71ceac38a3c9e276874160e4f65be1f6df11f",
	"anonymous+self-deletion":               "f9999d16e42f54e8748b0ed38f753009764e9d84dcd3e4a3bf82655752ad9183",
	"anonymous+anonymize+material":          "8cbe87ff963b4ea8580ba89bf05f27776f444593af733d3e73e25ac5a3420147",
	"anonymous+anonymize+self-deletion":     "a4f560bb5e1cd8223797f15f6691cc6c080252eed7e14e6c68d2e19801290f35",
	"anonymous+self-deletion+anonymize":     "14c2875c1ef40cb15112895fc5c090e83f1384bb9ed63a9dd9e55e8bd3d234fe",
	"passkey":                               "604c537071ff5c361dba3fe12ee2b375489f87ed4ee6b29fbd922d5f289ce5c1",
	"passkey+anonymize":                     "1df36bb89a460ed995d0418d171382b6b24a772742da31dfba5c8b4262adc6ab",
	"passkey+self-deletion":                 "68873356c355ac078ab4808d993d71dc05ed31e3ca4a5f00b33dd7919049020b",
	"passkey+anonymize+material":            "6c3f88283669cbc2928e339ce26326f7e837397cd5e17da85451add54432efc9",
	"passkey+anonymize+self-deletion":       "793498148400409c71605d2af1a2351fad20e90414712d83d9b975ae24bdc19e",
	"passkey+self-deletion+anonymize":       "4d8cf379e48bb888e10e2117a213c87efd64379a4b2358f75fe34b2d35de2474",
}

// Deletion now composes with every lifecycle-bearing predecessor and every
// stacked suffix, before or after it, and the final predicate keeps every
// selected purpose.
func TestOrganizationDeletionComposesWithEveryConsumptionHistory(t *testing.T) {
	for _, combination := range [][]string{
		{"anonymous", "deletion"},
		{"passkey", "deletion"},
		{"lifecycle", "deletion", "anonymize"},
		{"lifecycle", "deletion", "self-deletion"},
		{"lifecycle", "self-deletion", "deletion"},
		{"lifecycle", "anonymize", "self-deletion", "deletion"},
		{"lifecycle", "deletion", "anonymize", "self-deletion"},
		{"lifecycle", "deletion", "anonymize", "material"},
		{"anonymous", "deletion", "anonymize"},
		{"passkey", "anonymize", "deletion"},
	} {
		t.Run(strings.Join(combination, "+"), func(t *testing.T) {
			_, history := historyDigest(t, consumptionComposition(combination[0], combination[1:]...))
			cutover := ""
			for _, step := range history {
				if strings.HasSuffix(step.Name(), "_consumption_cutover") {
					cutover = step.UpSQL()
				}
			}
			purposes := []string{"identity.organization.archive", "identity.organization.restore", "identity.organization.delete"}
			for _, suffix := range combination[1:] {
				switch suffix {
				case "anonymize":
					purposes = append(purposes, "identity.user.anonymize")
				case "self-deletion":
					purposes = append(purposes, "identity.deletion.request")
				}
			}
			for _, purpose := range purposes {
				if !strings.Contains(cutover, "'"+purpose+"'") {
					t.Fatal("the last consumption cutover dropped a selected purpose", purpose)
				}
			}
		})
	}
}

// A stacked suffix may not repeat, and a native replacement after a stacked
// suffix would drop its purpose.
func TestConsumptionCompositionRefusesRepeatsAndLateReplacements(t *testing.T) {
	for _, combination := range [][]string{
		{"lifecycle", "deletion", "deletion"},
		{"lifecycle", "anonymize", "anonymize"},
		{"none", "deletion"},
	} {
		if _, err := consumptionComposition(combination[0], combination[1:]...).Load(t.Context()); err == nil {
			t.Fatal("an invalid consumption composition loaded", combination)
		}
	}
}

// The material validator authenticates a deletion suffix only as a whole,
// from its add step; a later deletion step without it is refused.
func TestMaterialRefusesAPartialDeletionSuffix(t *testing.T) {
	history, err := consumptionComposition("lifecycle", "deletion").Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, drop := range []int{len(history) - 3, len(history) - 2} {
		partial := append(append([]migrations.Migration(nil), history[:drop]...), history[drop+1:]...)
		if validUserAnonymizeMaterialPredecessors(t.Context(), partial, 1000) {
			t.Fatal("a partial deletion suffix authenticated as a material predecessor", drop)
		}
	}
	if !validUserAnonymizeMaterialPredecessors(t.Context(), history, 1000) {
		t.Fatal("the complete deletion suffix was refused as a material predecessor")
	}
}
