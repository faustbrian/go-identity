package postgres

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The selection SQL is kept byte-stable; this proves its IN-lists are exactly
// the ones the closed purpose table implies, so the two cannot drift.
func TestEmailDeliveryMetadataSQLFollowsPurposeTable(t *testing.T) {
	var directPurposes, directCommands, birthPurposes, birthCommands, genericCommands, capabilities []string
	for _, p := range EmailDeliveryMetadataPurposes() {
		switch p.Binding {
		case EmailDeliveryMetadataDirect:
			directPurposes = append(directPurposes, p.Purpose)
			directCommands = append(directCommands, p.CommandPurposes...)
		case EmailDeliveryMetadataSignupBirth:
			birthPurposes = append(birthPurposes, p.Purpose)
			birthCommands = append(birthCommands, p.CommandPurposes...)
		case EmailDeliveryMetadataOriginCapability:
			capabilities = append(capabilities, p.CapabilityPurpose)
			for _, command := range p.CommandPurposes {
				pair := "o.purpose='" + p.CapabilityPurpose + "' AND i.command_purpose='" + command + "' AND i.purpose='" + p.Purpose + "'"
				if !strings.Contains(emailDeliveryMetadataOriginPairsSQL, pair) {
					t.Fatal("origin pair missing from SQL", pair)
				}
			}
		case EmailDeliveryMetadataGenericEnqueue:
			if p.Purpose != "" {
				t.Fatal("a generic enqueue entry must admit any purpose")
			}
			genericCommands = append(genericCommands, p.CommandPurposes...)
		default:
			t.Fatal("unknown binding", p.Binding)
		}
	}
	// The direct candidate set also admits birth commands, so a direct row
	// carrying one reaches the validator and fails closed instead of vanishing.
	directPurposes = append(directPurposes, birthPurposes...)
	directCommands = append(directCommands, birthCommands...)
	direct, birth := emailDeliveryMetadataDirectSQL, emailDeliveryMetadataBirthSQL
	for _, c := range []struct {
		sql, column string
		want        []string
	}{
		{direct, "purpose", directPurposes},
		{direct, "command_purpose", directCommands},
		{birth, "command_purpose", birthCommands},
		{direct, "OR command_purpose", genericCommands},
	} {
		if got := sqlInList(t, c.sql, c.column); !slices.Equal(got, sortedUnique(c.want)) {
			t.Fatalf("%s list %v, want %v", c.column, got, sortedUnique(c.want))
		}
	}
	// The snapshot count statement selects exactly the same candidates.
	for _, column := range []struct {
		name string
		want []string
	}{{"purpose", directPurposes}, {"command_purpose", directCommands}, {"OR command_purpose", genericCommands}} {
		if got := sqlInList(t, emailDeliveryMetadataCountSQL, column.name); !slices.Equal(got, sortedUnique(column.want)) {
			t.Fatalf("count statement %s list %v, want %v", column.name, got, sortedUnique(column.want))
		}
	}
	if got := sqlInList(t, emailDeliveryMetadataOriginsSQL, "purpose"); !slices.Equal(got, sortedUnique(capabilities)) {
		t.Fatalf("origin capability list %v, want %v", got, sortedUnique(capabilities))
	}
	if strings.Count(emailDeliveryMetadataOriginPairsSQL, "o.purpose=") != len(capabilities) {
		t.Fatal("origin pairs SQL holds a pair the table does not")
	}
	if !strings.Contains(birth, "AND purpose='"+sortedUnique(birthPurposes)[0]+"'") || len(sortedUnique(birthPurposes)) != 1 {
		t.Fatal("birth purpose does not follow the table")
	}
}

func TestEmailDeliveryMetadataPurposesReturnsACopy(t *testing.T) {
	first := EmailDeliveryMetadataPurposes()
	first[0].Purpose, first[0].CommandPurposes[0] = "changed", "changed"
	if again := EmailDeliveryMetadataPurposes(); again[0].Purpose == "changed" || again[0].CommandPurposes[0] == "changed" {
		t.Fatal("caller mutated the closed purpose table")
	}
}

func sqlInList(t *testing.T, sql, column string) []string {
	t.Helper()
	pattern := `AND \(?` + column
	if strings.HasPrefix(column, "OR ") {
		pattern = column
	}
	m := regexp.MustCompile(pattern + ` IN \(([^)]*)\)`).FindStringSubmatch(sql)
	if m == nil {
		t.Fatal("no IN list for", column)
	}
	var out []string
	for _, v := range strings.Split(m[1], ",") {
		out = append(out, strings.Trim(v, "'"))
	}
	return sortedUnique(out)
}

func sortedUnique(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}
