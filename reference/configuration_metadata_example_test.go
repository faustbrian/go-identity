package reference_test

import (
	"context"
	"fmt"

	"github.com/faustbrian/go-identity/reference"
)

func ExampleServer_ReferenceDiagnostics_configurationMetadata() {
	// Use the deployment's constructed server and its operator context.
	printLimits := func(ctx context.Context, server *reference.Server) error {
		selection, err := reference.NewDiagnosticsContext(
			reference.DiagnosticHTTPTransportLimits,
			reference.DiagnosticOrganizationLimits,
			reference.DiagnosticHTTPPreAuthSessionLifetime,
		)
		if err != nil {
			return err
		}
		result, err := server.ReferenceDiagnostics(ctx, reference.ReferenceDiagnosticsRequest{Context: selection})
		if err != nil {
			return err
		}
		if limits, present := result.Summary.HTTPTransportLimits(); present {
			fmt.Println("ordinary HTTP body bytes:", limits.MaximumBodyBytes)
		}
		if limits, present := result.Summary.OrganizationLimits(); present {
			fmt.Println("organizations selected:", limits.OrganizationEnabled, "member ceiling:", limits.MaximumMembers)
		}
		if lifetime, present := result.Summary.HTTPPreAuthSessionLifetime(); present {
			fmt.Println("HTTP pre-auth remember default:", lifetime.RememberDefault)
		}
		return nil
	}
	_ = printLimits
}
