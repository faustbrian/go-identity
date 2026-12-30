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
	var directPairs, birthPurposes, birthCommands, genericCommands, capabilities, otpPurposes []string
	for _, p := range EmailDeliveryMetadataPurposes() {
		switch p.Binding {
		case EmailDeliveryMetadataDirect:
			for _, command := range p.CommandPurposes {
				directPairs = append(directPairs, p.Purpose+"|"+command)
			}
		case EmailDeliveryMetadataSignupBirth:
			birthPurposes = append(birthPurposes, p.Purpose)
			birthCommands = append(birthCommands, p.CommandPurposes...)
			for _, command := range p.CommandPurposes {
				directPairs = append(directPairs, p.Purpose+"|"+command)
			}
		case EmailDeliveryMetadataOriginCapability:
			capabilities = append(capabilities, p.CapabilityPurpose)
			for _, command := range p.CommandPurposes {
				pair := "o.purpose='" + p.CapabilityPurpose + "' AND i.command_purpose='" + command + "' AND i.purpose='" + p.Purpose + "'"
				if !strings.Contains(emailDeliveryMetadataOriginPairsSQL, pair) {
					t.Fatal("origin pair missing from SQL", pair)
				}
			}
		case EmailDeliveryMetadataOTPOrigin:
			otpPurposes = append(otpPurposes, p.Purpose)
			// Native Send records origins only for identity.otp.send and
			// the pre-auth MFA login send, which carries otp-mfa.
			if !slices.Equal(p.CommandPurposes, []string{"identity.otp.send"}) && (p.Purpose != "otp-mfa" || !slices.Equal(p.CommandPurposes, []string{"identity.mfa.otp-send"})) {
				t.Fatal("an OTP origin entry must come from native Send", p.Purpose)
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
	// The subject read selects exactly the table's (purpose, command) pairs,
	// never a cross product, plus every signup birth pair so a subject row
	// carrying one fails closed instead of vanishing. The count statement
	// selects the same pairs.
	direct, birth := emailDeliveryMetadataDirectSQL, emailDeliveryMetadataBirthSQL
	for _, sql := range []string{direct, emailDeliveryMetadataCountSQL} {
		if got := sqlPairs(t, sql); !slices.Equal(got, sortedUnique(directPairs)) {
			t.Fatalf("direct pairs %v, want %v", got, sortedUnique(directPairs))
		}
		if got := sqlInList(t, sql, "OR command_purpose"); !slices.Equal(got, sortedUnique(genericCommands)) {
			t.Fatalf("generic list %v, want %v", got, sortedUnique(genericCommands))
		}
	}
	if got := sqlInList(t, birth, "command_purpose"); !slices.Equal(got, sortedUnique(birthCommands)) {
		t.Fatalf("birth list %v, want %v", got, sortedUnique(birthCommands))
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

// The OTP origin statements are built from the table, for exactly the
// validated schema, and the option refuses anything but one plain name.
func TestWithOTPDeliveryOriginsBuildsFromTheTable(t *testing.T) {
	p := &privacyEmailDeliveryExportContributor{}
	if err := WithOTPDeliveryOrigins("otp_store")(p); err != nil || p.otp == nil {
		t.Fatal("a plain OTP schema was refused", err)
	}
	for _, sql := range []string{p.otp.intentsSQL, p.otp.countSQL} {
		if !strings.Contains(sql, `"otp_store"."user_anonymize_delivery_origins"`) || !strings.Contains(sql, "i.subject_id<>$3") {
			t.Fatal("OTP origin statement lost its quoted table or direct exclusion")
		}
		for _, entry := range EmailDeliveryMetadataPurposes() {
			for _, command := range entry.CommandPurposes {
				if entry.Binding == EmailDeliveryMetadataOTPOrigin && !strings.Contains(sql, "('"+entry.Purpose+"','"+command+"')") {
					t.Fatal("OTP origin statement misses", entry.Purpose, command)
				}
			}
		}
		// Only native Send's exact pairs: never otp-mfa under identity.otp.send
		// nor otp-signin under the MFA send, and the intent's command purpose
		// must be the origin's.
		for _, never := range []string{"('otp-mfa','identity.otp.send')", "('otp-signin','identity.mfa.otp-send')"} {
			if strings.Contains(sql, never) {
				t.Fatal("OTP origin statement selects a pair native Send never records", never)
			}
		}
		if !strings.Contains(sql, "i.command_purpose=o.command_purpose") {
			t.Fatal("OTP origin statement does not bind the intent to the origin's command purpose")
		}
	}
	if !strings.HasPrefix(p.otp.countSQL, emailDeliveryMetadataCountSQL) {
		t.Fatal("OTP count does not extend the base snapshot count")
	}
	if err := WithOTPDeliveryOrigins("otp_store")(p); err == nil {
		t.Fatal("a second OTP schema was accepted")
	}
	for _, bad := range []string{"", "otp\x00store", strings.Repeat("s", 64)} {
		if err := WithOTPDeliveryOrigins(bad)(&privacyEmailDeliveryExportContributor{}); err == nil {
			t.Fatalf("OTP schema %q was accepted", bad)
		}
	}
	if _, err := NewEmailWithDeliveryHistoryPrivacyExportContributor(unavailableEmailDeliveryMetadataSource{}, nil); err == nil {
		t.Fatal("a nil option was accepted")
	}
}

// sqlPairs reads the (purpose,command_purpose) row-value list as sorted
// "purpose|command" strings.
func sqlPairs(t *testing.T, sql string) []string {
	t.Helper()
	m := regexp.MustCompile(`\(purpose,command_purpose\) IN \(((?:\('[^']*','[^']*'\),?)+)\)`).FindStringSubmatch(sql)
	if m == nil {
		t.Fatal("no direct pair list")
	}
	var out []string
	for _, pair := range regexp.MustCompile(`\('([^']*)','([^']*)'\)`).FindAllStringSubmatch(m[1], -1) {
		out = append(out, pair[1]+"|"+pair[2])
	}
	return sortedUnique(out)
}

// The producer pairs R1 found are exported, and a pair no producer emits
// for a signed-in user, such as otp-mfa under identity.otp.send, is never
// selected.
func TestEmailDeliveryMetadataDirectPairsAreExact(t *testing.T) {
	pairs := sqlPairs(t, emailDeliveryMetadataDirectSQL)
	for _, want := range []string{"otp-step-up|identity.mfa.otp-send", "otp-step-up|identity.otp.send", "otp-mfa|identity.mfa.otp-send"} {
		if !slices.Contains(pairs, want) {
			t.Fatal("producer pair not selected", want)
		}
	}
	for _, never := range []string{"otp-mfa|identity.otp.send", "identity.email.change-notification|identity.email.verification-send", "otp-signin|identity.otp.send"} {
		if slices.Contains(pairs, never) {
			t.Fatal("a pair no subject producer emits is selected", never)
		}
	}
}
