package config

import (
	"fmt"
	"strings"
	"testing"
)

// GH #55: weight 0 drains nothing (it was treated as 1), so check refuses it.
func TestWeightZeroIsRefused(t *testing.T) {
	y := strings.Replace(fmt.Sprintf(base, okRule, ""), "strategy: least-calls", "strategy: weighted", 1)
	y = strings.Replace(y, "      - uri: 'sip:192.0.2.10:5060'\n", "      - uri: 'sip:192.0.2.10:5060'\n        weight: 0\n", 1)
	if diags := check(t, y); !hasDiag(diags, Error, "weight 0 would still get calls") {
		t.Fatalf("weight 0 not refused: %s", dump(diags))
	}
}

func TestWeightOneIsFine(t *testing.T) {
	y := strings.Replace(fmt.Sprintf(base, okRule, ""), "strategy: least-calls", "strategy: weighted", 1)
	y = strings.Replace(y, "      - uri: 'sip:192.0.2.10:5060'\n", "      - uri: 'sip:192.0.2.10:5060'\n        weight: 1\n", 1)
	if diags := check(t, y); len(diags) != 0 {
		t.Fatalf("weight 1 should be clean: %s", dump(diags))
	}
}
