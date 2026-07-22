package version

import "testing"

func TestCurrentIsSet(t *testing.T) {
	if Current == "" {
		t.Fatal("Current must not be empty")
	}
}
