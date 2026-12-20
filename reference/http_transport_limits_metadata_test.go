package reference

import (
	"encoding/json"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestHTTPTransportLimitsMetadataReportsValidatedConfiguration(t *testing.T) {
	cases := []struct {
		name    string
		limits  identityhttp.Limits
		timeout time.Duration
		want    HTTPTransportLimitsMetadata
	}{
		{
			name: "distinct limits above probe budget",
			limits: identityhttp.Limits{MaximumHeaderBytes: 8192, MaximumURLBytes: 2048,
				MaximumBodyBytes: 32768, MaximumDecodedBytes: 16384, MaximumFields: 55, MaximumDepth: 7},
			timeout: 5 * time.Second,
			want: HTTPTransportLimitsMetadata{MaximumParsedHeaderBytes: 8192, MaximumURLBytes: 2048,
				MaximumBodyBytes: 32768, MaximumDecodedBytes: 16384, MaximumFields: 55, MaximumDepth: 7,
				HandlerTimeout: 5 * time.Second},
		},
		{
			name: "independent deployment limits",
			limits: identityhttp.Limits{MaximumHeaderBytes: 4096, MaximumURLBytes: 1024,
				MaximumBodyBytes: 12288, MaximumDecodedBytes: 6144, MaximumFields: 31, MaximumDepth: 11},
			timeout: time.Second,
			want: HTTPTransportLimitsMetadata{MaximumParsedHeaderBytes: 4096, MaximumURLBytes: 1024,
				MaximumBodyBytes: 12288, MaximumDecodedBytes: 6144, MaximumFields: 31, MaximumDepth: 11,
				HandlerTimeout: time.Second},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config, dependencies, features := serverFixture(t)
			config.HTTP.Network.Limits = tc.limits
			config.HTTP.HandlerTimeout = tc.timeout
			server, err := NewServer(config, dependencies, features)
			if err != nil {
				t.Fatal(err)
			}
			metadata, present := server.HTTPTransportLimitsMetadata()
			if !present || metadata != tc.want {
				t.Fatalf("transport metadata = %+v, present = %t, want %+v", metadata, present, tc.want)
			}
			config.HTTP.Network.Limits = identityhttp.Limits{}
			config.HTTP.HandlerTimeout = 0
			metadata.MaximumParsedHeaderBytes = 1
			metadata.HandlerTimeout = time.Nanosecond
			features.state.mu.Lock()
			features.state.closed = true
			features.state.mu.Unlock()
			if next, present := server.HTTPTransportLimitsMetadata(); !present || next != tc.want || next == metadata {
				t.Fatal("transport metadata did not preserve the detached constructed bounds")
			}
		})
	}
}

func TestHTTPTransportLimitsMetadataIsAClosedScalarProjection(t *testing.T) {
	config, dependencies, features := serverFixture(t)
	server, err := NewServer(config, dependencies, features)
	if err != nil {
		t.Fatal(err)
	}
	metadata, present := server.HTTPTransportLimitsMetadata()
	if !present {
		t.Fatal("constructed transport metadata unavailable")
	}
	encoded, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]uint64
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal("transport projection contains nonnumeric data")
	}
	want := map[string]uint64{
		"MaximumParsedHeaderBytes": 8192, "MaximumURLBytes": 1024, "MaximumBodyBytes": 1024,
		"MaximumDecodedBytes": 1024, "MaximumFields": 32, "MaximumDepth": 4, "HandlerTimeout": uint64(time.Second),
	}
	if len(fields) != len(want) {
		t.Fatal("transport projection contains unexpected fields")
	}
	for field, value := range want {
		if fields[field] != value {
			t.Errorf("transport projection omitted or changed %s", field)
		}
	}
}

func TestHTTPTransportLimitsMetadataUnavailableWithoutSuccessfulConstruction(t *testing.T) {
	assertAbsent := func(server *Server) {
		t.Helper()
		if metadata, present := server.HTTPTransportLimitsMetadata(); present || metadata != (HTTPTransportLimitsMetadata{}) {
			t.Fatal("unconstructed router reported validated limits")
		}
	}
	assertAbsent(nil)
	assertAbsent(&Server{})
	for _, tc := range []struct {
		name   string
		mutate func(*ReferenceConfig)
	}{
		{"invalid ordinary decoder limits", func(c *ReferenceConfig) { c.HTTP.Network.Limits.MaximumDepth = 0 }},
		{"invalid router timeout", func(c *ReferenceConfig) { c.HTTP.HandlerTimeout = 31 * time.Second }},
		{"invalid router document", func(c *ReferenceConfig) { c.HTTP.Document.Title = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, dependencies, features := serverFixture(t)
			tc.mutate(&config)
			server, err := NewServer(config, dependencies, features)
			if err == nil || server != nil {
				t.Fatal("invalid construction returned a server")
			}
			assertAbsent(server)
		})
	}
}
