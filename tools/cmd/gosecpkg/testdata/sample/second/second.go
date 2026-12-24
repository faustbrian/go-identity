// Package second gives the sample module a second package to scan.
package second

import "os"

// Drop drops an error (G104).
func Drop() { os.Remove("z") }
