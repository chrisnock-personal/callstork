package config

import (
	"fmt"
	"strings"
	"testing"
)

// GH #57: the built-in 8s setup deadline applies when only attempt_timeout is set.
func TestAttemptAboveBuiltinDeadlineIsRefused(t *testing.T) {
	y := strings.Replace(fmt.Sprintf(base, okRule, ""), "  attempt_timeout: 2s\n  setup_deadline: 8s\n", "  attempt_timeout: 10s\n", 1)
	if diags := check(t, y); !hasDiag(diags, Error, "attempt_timeout (10s) must be shorter than setup_deadline (8s)") {
		t.Fatalf("defaults attempt over built-in deadline not refused: %s", dump(diags))
	}
}

func TestPoolAttemptAboveBuiltinDeadlineIsRefused(t *testing.T) {
	y := strings.Replace(fmt.Sprintf(base, okRule, ""), "  attempt_timeout: 2s\n  setup_deadline: 8s\n", "", 1)
	y = strings.Replace(y, "    strategy: least-calls\n", "    strategy: least-calls\n    attempt_timeout: 10s\n", 1)
	if diags := check(t, y); !hasDiag(diags, Error, "pool \"dids\": attempt_timeout (10s) must be shorter than setup_deadline (8s)") {
		t.Fatalf("pool attempt over built-in deadline not refused: %s", dump(diags))
	}
}

func TestAttemptUnderLongerDeadlineIsFine(t *testing.T) {
	y := strings.Replace(fmt.Sprintf(base, okRule, ""), "  attempt_timeout: 2s\n  setup_deadline: 8s\n", "  setup_deadline: 20s\n", 1)
	if diags := check(t, y); len(diags) != 0 {
		t.Fatalf("attempt 2s under deadline 20s should be clean: %s", dump(diags))
	}
}
