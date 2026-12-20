package postgres

import (
	"fmt"

	"github.com/faustbrian/go-identity/risk"
)

func (HIBPConfigurationChangeConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("HIBPConfigurationChangeConfig[REDACTED]"))
}
func (HIBPConfigurationChangeConfig) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (HIBPConfigurationChangeConfig) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (HIBPConfigurationChangeAuthority) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("HIBPConfigurationChangeAuthority[REDACTED]"))
}
func (HIBPConfigurationChangeAuthority) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (HIBPConfigurationChangeAuthority) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (HIBPConfigurationChangeExecutorConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("HIBPConfigurationChangeExecutorConfig[REDACTED]"))
}
func (HIBPConfigurationChangeExecutorConfig) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (HIBPConfigurationChangeExecutorConfig) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (HIBPConfigurationChangeExecutor) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("HIBPConfigurationChangeExecutor[REDACTED]"))
}
func (HIBPConfigurationChangeExecutor) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (HIBPConfigurationChangeExecutor) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (HIBPCurrentConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("HIBPCurrentConfiguration[REDACTED]"))
}
func (HIBPCurrentConfiguration) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (HIBPCurrentConfiguration) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
