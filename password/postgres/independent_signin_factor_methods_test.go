package passwordpostgres

import "testing"

// Username and verified-phone sign-in select only independently enrolled
// factors: TOTP and a security key, never OTP or a recovery code.
func TestIndependentSigninFactorMethods(t *testing.T) {
	for _, row := range []struct {
		methods []string
		want    bool
	}{
		{nil, true},
		{[]string{"totp"}, true},
		{[]string{"security-key"}, true},
		{[]string{"totp", "security-key"}, true},
		{[]string{"otp"}, false},
		{[]string{"recovery-code"}, false},
		{[]string{"totp", "otp"}, false},
		{[]string{"security-key", "recovery-code"}, false},
	} {
		if got := independentSigninFactorMethods(row.methods); got != row.want {
			t.Fatalf("methods %v: got %v, want %v", row.methods, got, row.want)
		}
	}
}
