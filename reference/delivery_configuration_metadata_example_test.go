package reference_test

import (
	"context"
	"fmt"

	"github.com/faustbrian/go-identity/reference"
)

func ExampleFeatureSet_DeliveryConfigurationMetadata() {
	var features reference.FeatureSet // Use the deployment's composed FeatureSet.
	if metadata, present := features.DeliveryConfigurationMetadata(); present {
		for _, policy := range metadata.Policies {
			fmt.Println(policy.Version, policy.Attempts, policy.SenderTimeout, policy.SenderConcurrency, policy.BackoffCeilings, policy.DedupeTTL)
		}
		fmt.Println("callback body budget:", metadata.ProviderReceiptBytes)
	} else {
		fmt.Println("delivery configuration unavailable")
	}
	// Output: delivery configuration unavailable
}

func ExampleDiagnosticsSummary_DeliveryConfiguration() {
	read := func(ctx context.Context, server *reference.Server) error {
		selection, err := reference.NewDiagnosticsContext(reference.DiagnosticDeliveryConfiguration, reference.DiagnosticDeliveryWorkers)
		if err != nil {
			return err
		}
		result, err := server.ReferenceDiagnostics(ctx, reference.ReferenceDiagnosticsRequest{Context: selection})
		if err != nil {
			return err
		}
		if metadata, present := result.Summary.DeliveryConfiguration(); present {
			for _, policy := range metadata.Policies {
				fmt.Println("policy version:", policy.Version, "sender-instance concurrency:", policy.SenderConcurrency)
			}
		}
		if workers, present := result.Summary.DeliveryWorkers(); present {
			fmt.Println("graph-wide sender concurrency:", workers.GraphSenderConcurrency)
		}
		return nil
	}
	_ = read // Invoke with the deployment's constructed server and operator context.
}
