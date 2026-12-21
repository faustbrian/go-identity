package reference_test

import (
	"context"
	"fmt"

	"github.com/faustbrian/go-identity/reference"
)

func ExampleDiagnosticsSummary_LocalizationConfiguration() {
	selection, err := reference.NewDiagnosticsContext(reference.DiagnosticLocalizationConfiguration)
	if err != nil {
		panic(err)
	}
	// Use the deployment's constructed server; this read needs no initialization.
	read := func(ctx context.Context, server *reference.Server) error {
		result, err := server.ReferenceDiagnostics(ctx, reference.ReferenceDiagnosticsRequest{Context: selection})
		if err != nil {
			return err
		}
		if metadata, present := result.Summary.LocalizationConfiguration(); present {
			fmt.Println(metadata.DefaultLocale, metadata.Locales)
		} else {
			fmt.Println("localization configuration unavailable")
		}
		return nil
	}
	_ = read
}
