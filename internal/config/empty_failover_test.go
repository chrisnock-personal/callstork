package config

import (
	"fmt"
	"strings"
	"testing"
)

// GH #58: failover_on: [] used to turn every failover reason on.
func TestEmptyFailoverOnIsRefused(t *testing.T) {
	y := strings.Replace(fmt.Sprintf(base, okRule, ""), "    strategy: least-calls\n", "    strategy: least-calls\n    failover_on: []\n", 1)
	if diags := check(t, y); !hasDiag(diags, Error, "failover_on is empty") {
		t.Fatalf("empty failover_on not refused: %s", dump(diags))
	}
}

func TestFailoverOnWithReasonsIsFine(t *testing.T) {
	y := strings.Replace(fmt.Sprintf(base, okRule, ""), "    strategy: least-calls\n", "    strategy: least-calls\n    failover_on: [timeout]\n", 1)
	if diags := check(t, y); len(diags) != 0 {
		t.Fatalf("failover_on with a reason should be clean: %s", dump(diags))
	}
}
