package config

import (
	"fmt"
	"testing"
)

// GH #56: a second YAML document after --- used to be ignored silently.
func TestSecondDocumentIsRefused(t *testing.T) {
	y := fmt.Sprintf(base, okRule, "") + "---\nrules: []\nthis_is_ignored: true\n"
	if diags := check(t, y); !hasDiag(diags, Error, "second YAML document") {
		t.Fatalf("second document not refused: %s", dump(diags))
	}
}

func TestSingleDocumentWithTrailingDocumentEndIsFine(t *testing.T) {
	y := fmt.Sprintf(base, okRule, "") + "...\n"
	if diags := check(t, y); len(diags) != 0 {
		t.Fatalf("a document end marker alone should be clean: %s", dump(diags))
	}
}
