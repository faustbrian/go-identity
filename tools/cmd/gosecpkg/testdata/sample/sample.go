package sample

import (
	"os"
	"strconv"
)

// Unchecked drops an error (G104).
func Unchecked() { os.Remove("x") }

// Narrow converts without a bound (G115).
func Narrow(n int) int8 { return int8(n) }

// Justified is suppressed with a named, reasoned annotation.
func Justified(n int) int8 {
	return int8(n % 100) // #nosec G115 -- n % 100 fits int8.
}

// Unjustified names no reason, so the suppression does not count.
func Unjustified(n int) int8 {
	return int8(n) // #nosec G115
}

// Quoted formats an integer; it has no finding.
func Quoted(n int) string { return strconv.Quote(strconv.Itoa(n)) }
