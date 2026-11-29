package testcmd

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/chrisnock-personal/callstork/internal/proxy"
	"gopkg.in/yaml.v3"
)

// NumberCase is one row of a table-driven number test file.
type NumberCase struct {
	Number             string `yaml:"number"`
	Peer               string `yaml:"peer"`
	From               string `yaml:"from"`
	ToHost             string `yaml:"to_host"`
	FromUser           string `yaml:"from_user"`
	ToUser             string `yaml:"to_user"`
	ExpectedRule       string `yaml:"expected_rule"`
	ExpectedRequestURI string `yaml:"expected_request_uri"`
}

type numberFile struct {
	Numbers []NumberCase `yaml:"numbers"`
}

// ReadNumbers loads a table of number -> expected rule / Request-URI cases.
func ReadNumbers(path string) ([]NumberCase, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f numberFile
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(f.Numbers) == 0 {
		return nil, fmt.Errorf("%s: no numbers in the table", path)
	}
	return f.Numbers, nil
}

// CheckNumbers runs every row against a compiled runtime. A row with an empty
// expected_rule asserts that no rule matches.
func CheckNumbers(rt *proxy.Runtime, cases []NumberCase, out io.Writer) error {
	failed := 0
	for i, tc := range cases {
		decision, err := Decide(rt, Options{
			Number: tc.Number, Peer: tc.Peer, From: tc.From, ToHost: tc.ToHost,
			FromUser: tc.FromUser, ToUser: tc.ToUser,
		})
		if err != nil {
			fmt.Fprintf(out, "FAIL [%d] %s: %v\n", i+1, tc.Number, err)
			failed++
			continue
		}
		var problems []string
		if decision.Rule != tc.ExpectedRule {
			problems = append(problems, fmt.Sprintf("rule %q, expected %q", decision.Rule, tc.ExpectedRule))
		}
		if tc.ExpectedRequestURI != "" && decision.RequestURI != tc.ExpectedRequestURI {
			problems = append(problems, fmt.Sprintf("request_uri %q, expected %q", decision.RequestURI, tc.ExpectedRequestURI))
		}
		if len(problems) != 0 {
			fmt.Fprintf(out, "FAIL [%d] %s: %s\n", i+1, tc.Number, strings.Join(problems, ", "))
			failed++
			continue
		}
		fmt.Fprintf(out, "PASS [%d] %s -> %s", i+1, tc.Number, decision.Rule)
		if decision.RequestURI != "" {
			fmt.Fprintf(out, " (%s)", decision.RequestURI)
		}
		fmt.Fprintln(out)
	}
	fmt.Fprintf(out, "%d number case(s) passed, %d failed\n", len(cases)-failed, failed)
	if failed != 0 {
		return fmt.Errorf("%d number case(s) failed", failed)
	}
	return nil
}
