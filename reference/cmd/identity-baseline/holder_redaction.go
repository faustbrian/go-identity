package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
)

// errSensitiveSerialization refuses to encode a value holding key material.
var errSensitiveSerialization = errors.New("baseline: sensitive serialization refused")

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.
// credentials and registrationInputs are persisted as private JSON files,
// so they only add LogValue.
func (baselineGraph) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "main.baselineGraph(redacted)")
}
func (baselineGraph) LogValue() slog.Value {
	return slog.StringValue("main.baselineGraph(redacted)")
}
func (baselineGraph) MarshalJSON() ([]byte, error) {
	return nil, errSensitiveSerialization
}
func (baselineGraph) MarshalText() ([]byte, error) {
	return nil, errSensitiveSerialization
}
func (credentials) LogValue() slog.Value {
	return slog.StringValue("baseline credentials(redacted)")
}
func (operatorRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "main.operatorRequest(redacted)")
}
func (operatorRequest) LogValue() slog.Value {
	return slog.StringValue("main.operatorRequest(redacted)")
}
func (operatorRequest) MarshalJSON() ([]byte, error) {
	return nil, errSensitiveSerialization
}
func (operatorRequest) MarshalText() ([]byte, error) {
	return nil, errSensitiveSerialization
}
func (registrationInputs) LogValue() slog.Value {
	return slog.StringValue("local OAuth inputs(redacted)")
}
