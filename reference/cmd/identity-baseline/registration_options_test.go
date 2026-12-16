package main

import "testing"

func TestBaselineRegistrationRequiresExplicitPrivateLocalSelection(t *testing.T) {
	for _, operation := range []string{"migrate", "serve", "provision-oauth-registration"} {
		t.Run(operation, func(t *testing.T) {
			args := []string{operation, "--local-capture", "--directory", "private-run", "--dsn-file", "private-dsn", "--oauth-registration-file", "private-oauth.json"}
			if _, err := parseOptions(args); err != nil {
				t.Fatal("explicit private local registration profile rejected", err)
			}
			for _, extra := range [][]string{{"--password-reset"}, {"--password-change"}, {"--email-otp"}, {"--origin", "https://public.example:8443"}} {
				if _, err := parseOptions(append(args, extra...)); err == nil {
					t.Fatal("registration accepted an unqualified combined or nonlocal profile")
				}
			}
		})
	}
	if _, err := parseOptions([]string{"provision-oauth-registration", "--local-capture", "--directory", "private-run", "--dsn-file", "private-dsn"}); err == nil {
		t.Fatal("provisioning accepted without original private token custody")
	}
	for _, operation := range []string{"init", "exercise", "exercise-reset", "exercise-change", "reconcile-audits"} {
		if _, err := parseOptions([]string{operation, "--local-capture", "--directory", "private-run", "--dsn-file", "private-dsn", "--oauth-registration-file", "private-oauth.json"}); err == nil {
			t.Fatal("registration selected outside its explicit migration/serving boundary")
		}
	}
}
