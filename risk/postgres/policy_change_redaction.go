package postgres

import (
	"fmt"
	"io"

	"github.com/faustbrian/go-identity/risk"
)

func (RiskPolicyChangeConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "RiskPolicyChangeConfig(redacted)")
}
func (RiskPolicyChangeConfig) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (RiskPolicyChangeConfig) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (RiskPolicyChangeAuthority) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "RiskPolicyChangeAuthority(redacted)")
}
func (RiskPolicyChangeAuthority) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (RiskPolicyChangeAuthority) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (RiskPolicySelection) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "RiskPolicySelection(redacted)")
}
func (RiskPolicySelection) MarshalJSON() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }
func (RiskPolicySelection) MarshalText() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }

func (RiskPolicyChangeExecutorConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "RiskPolicyChangeExecutorConfig(redacted)")
}
func (RiskPolicyChangeExecutorConfig) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (RiskPolicyChangeExecutorConfig) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (RiskPolicyChangeExecutor) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "RiskPolicyChangeExecutor(redacted)")
}
func (RiskPolicyChangeExecutor) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (RiskPolicyChangeExecutor) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

func (RiskCurrentPolicy) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "RiskCurrentPolicy(redacted)")
}
func (RiskCurrentPolicy) MarshalJSON() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }
func (RiskCurrentPolicy) MarshalText() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }
