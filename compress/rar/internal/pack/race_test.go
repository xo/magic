//go:build race

package pack

// The race detector makes the coders slow.
func init() { slowTests = false }
