package postgres

import (
	"fmt"
	"github.com/faustbrian/go-identity/otp"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x AttemptCodecConfig) LogValue() slog.Value            { return slog.StringValue(fmt.Sprint(x)) }
func (x ContributorConfig) LogValue() slog.Value             { return slog.StringValue(fmt.Sprint(x)) }
func (x FirstPasswordSessionConfig) LogValue() slog.Value    { return slog.StringValue(fmt.Sprint(x)) }
func (x PhoneMFAChallengeConfig) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x SessionAdmissionConfig) LogValue() slog.Value        { return slog.StringValue(fmt.Sprint(x)) }
func (x lockoutProfile) LogValue() slog.Value                { return slog.StringValue(fmt.Sprint(x)) }
func (x sendInitiationConfig) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
func (sendInitiationConfig) MarshalJSON() ([]byte, error)    { return nil, otp.ErrSensitiveSerialization }
func (x sendInitiationConfig) MarshalText() ([]byte, error)  { return x.MarshalJSON() }
func (x sendInitiationProfile) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (sendInitiationProfile) MarshalJSON() ([]byte, error)   { return nil, otp.ErrSensitiveSerialization }
func (x sendInitiationProfile) MarshalText() ([]byte, error) { return x.MarshalJSON() }

// Services and states below now redact by value as well as by pointer.
func (x *AttemptCodec) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x *Contributor) LogValue() slog.Value  { return slog.StringValue(fmt.Sprint(x)) }
func (x SigninService) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
