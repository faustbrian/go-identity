package postgres

import (
	"fmt"
	"github.com/faustbrian/go-identity/risk"
	"io"
)

func (CaptchaSiteAuthorityConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.CaptchaSiteAuthorityConfig(redacted)")
}
func (CaptchaSiteAuthorityConfig) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (CaptchaSiteAuthorityConfig) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (CaptchaSiteAuthority) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.CaptchaSiteAuthority(redacted)")
}
func (CaptchaSiteAuthority) MarshalJSON() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }
func (CaptchaSiteAuthority) MarshalText() ([]byte, error) { return nil, risk.ErrSensitiveSerialization }
func (CaptchaSiteDisableExecutorConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.CaptchaSiteDisableExecutorConfig(redacted)")
}
func (CaptchaSiteDisableExecutorConfig) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (CaptchaSiteDisableExecutorConfig) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (CaptchaSiteDisableExecutor) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.CaptchaSiteDisableExecutor(redacted)")
}
func (CaptchaSiteDisableExecutor) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (CaptchaSiteDisableExecutor) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
