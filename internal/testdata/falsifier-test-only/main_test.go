package main

import (
	"testing"

	"github.com/google/uuid"
)

// The product binary never imports uuid; only this test does. The module
// graph must therefore classify uuid as test-only.
func TestUUIDIsImportedByTestsOnly(t *testing.T) {
	if uuid.Nil != [16]byte{} {
		t.Fatal("unexpected uuid.Nil value")
	}
}
