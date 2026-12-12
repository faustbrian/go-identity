package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestTrustedDeviceRevokeSessionActionRequiresExactNativeBinding(t *testing.T) {
	for _, test := range []struct {
		name    string
		binding identity.CommandBinding
		want    bool
	}{
		{
			name: "exact trusted device revoke",
			binding: identity.CommandBinding{
				OperationID:   "identity.mfa.trusted-device-revoke",
				SchemaID:      "mfa-trusted-device-revoke",
				SchemaVersion: 1,
			},
			want: true,
		},
		{
			name: "revoke operation with disable schema",
			binding: identity.CommandBinding{
				OperationID:   "identity.mfa.trusted-device-revoke",
				SchemaID:      "mfa-disable",
				SchemaVersion: 1,
			},
		},
		{
			name: "disable operation with revoke schema",
			binding: identity.CommandBinding{
				OperationID:   "identity.mfa.disable",
				SchemaID:      "mfa-trusted-device-revoke",
				SchemaVersion: 1,
			},
		},
		{
			name: "missing schema version",
			binding: identity.CommandBinding{
				OperationID:   "identity.mfa.trusted-device-revoke",
				SchemaID:      "mfa-trusted-device-revoke",
				SchemaVersion: 0,
			},
		},
		{
			name: "unsupported schema version",
			binding: identity.CommandBinding{
				OperationID:   "identity.mfa.trusted-device-revoke",
				SchemaID:      "mfa-trusted-device-revoke",
				SchemaVersion: 2,
			},
		},
		{
			name: "existing disable action",
			binding: identity.CommandBinding{
				OperationID:   "identity.mfa.disable",
				SchemaID:      "mfa-disable",
				SchemaVersion: 1,
			},
			want: true,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := nativeMFAActionBinding(test.binding); got != test.want {
				t.Fatalf("native MFA session action admitted = %t, want %t", got, test.want)
			}
		})
	}
}
