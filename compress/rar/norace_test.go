//go:build !race

package rar

import "testing"

// sampled runs every case. The race detector has one that skips some.
func sampled(*testing.T) {}
