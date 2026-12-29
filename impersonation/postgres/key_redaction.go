package impersonationpostgres

import (
	"fmt"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x Authentication) LogValue() slog.Value            { return slog.StringValue(fmt.Sprint(x)) }
func (x Config) LogValue() slog.Value                    { return slog.StringValue(fmt.Sprint(x)) }
func (x Config) MarshalText() ([]byte, error)            { return x.MarshalJSON() }
func (x GrantInventoryConfig) LogValue() slog.Value      { return slog.StringValue(fmt.Sprint(x)) }
func (x GrantInventoryInput) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x GrantInventoryService) LogValue() slog.Value     { return slog.StringValue(fmt.Sprint(x)) }
func (x KeyedApprovalCustody) LogValue() slog.Value      { return slog.StringValue(fmt.Sprint(x)) }
func (x KeyedApprovalService) LogValue() slog.Value      { return slog.StringValue(fmt.Sprint(x)) }
func (x KeyedRequestCustody) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x KeyedRequestService) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x KeyedStartCustody) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x KeyedStartCustody) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x KeyedStartService) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x KeyedStartService) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x QuorumInput) LogValue() slog.Value               { return slog.StringValue(fmt.Sprint(x)) }
func (x Service) LogValue() slog.Value                   { return slog.StringValue(fmt.Sprint(x)) }
func (x Service) MarshalText() ([]byte, error)           { return x.MarshalJSON() }
func (x StopAuthentication) LogValue() slog.Value        { return slog.StringValue(fmt.Sprint(x)) }
func (x UseInput) LogValue() slog.Value                  { return slog.StringValue(fmt.Sprint(x)) }
func (x UseInput) MarshalText() ([]byte, error)          { return x.MarshalJSON() }
