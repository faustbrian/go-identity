package oauthhttp

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/risk"
)

// failingEntropy fails every read, standing in for an unavailable
// crypto/rand source.
type failingEntropy struct{}

func (failingEntropy) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

// The forward proxy's risk check refuses as unavailable when it cannot draw
// the attempt's command ID, before it consults the evaluator. The test swaps
// crypto/rand.Reader and must not run in parallel.
func TestProxyForwardRiskRefusesWithoutCommandIDEntropy(t *testing.T) {
	previous := rand.Reader
	rand.Reader = failingEntropy{}
	defer func() { rand.Reader = previous }()
	if err := proxyForwardRisk(context.Background(), risk.Evaluator{}, "tenant-a", identityhttp.NetworkFacts{}, "transaction"); !errors.Is(err, identityhttp.ErrUnavailable) {
		t.Fatal("a missing command ID did not refuse the forward", err)
	}
}
