package reference_test

import (
	"fmt"

	"github.com/faustbrian/go-identity/reference"
)

func ExampleStoreSet_HTTPPreAuthSessionLifetimeMetadata() {
	var stores reference.StoreSet // Use the deployment's composed StoreSet.
	if metadata, present := stores.HTTPPreAuthSessionLifetimeMetadata(); present {
		fmt.Println(metadata.RememberDefault, metadata.AbsoluteTTL, metadata.IdleTTL, metadata.RefreshAfter, metadata.FreshFor)
	}
}

func ExampleStoreSet_HTTPEnterpriseSAMLSessionLifetimeMetadata() {
	var stores reference.StoreSet // Use the deployment's composed StoreSet.
	if metadata, present := stores.HTTPEnterpriseSAMLSessionLifetimeMetadata(); present {
		fmt.Println(metadata.RememberDefault, metadata.AbsoluteTTL, metadata.IdleTTL, metadata.RefreshAfter, metadata.FreshFor)
	}
}
