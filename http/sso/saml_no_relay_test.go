package ssohttp

import "testing"

func TestSAMLHTTPNoRelayStillRequiresOriginalFrontchannelAndNativeReceipt(t *testing.T) {
	proveSAMLHTTPSelectedFlow(t, true)
}
