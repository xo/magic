//go:build race

package pack

// The race detector makes the coders slow, and they have no goroutines.
func init() { slowTests = false }
