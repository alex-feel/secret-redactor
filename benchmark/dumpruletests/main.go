// Command dumpruletests prints the rule tests of the Betterleaks source tree it
// is built in, for `python -m benchmark external --rule-tests` and
// `python -m benchmark run --rule-tests`.
//
// It belongs in the cmd/dumpruletests directory of a checkout of
// github.com/betterleaks/betterleaks, because the package rulebuilder is
// internal to that module, and it is run there with
// `go run -buildvcs=true ./cmd/dumpruletests`, so that the build carries the
// checkout's revision. It prints one JSON object: the revision, the number of
// rules the default configuration registers, and for every test of every such
// rule its rule id, its kind, its input, its expected secrets and the value of
// its path attribute, or null when it sets none. It prints no test name.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime/debug"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
	// The rules register themselves when their package loads.
	_ "github.com/betterleaks/betterleaks/v2/rules"
)

type record struct {
	Rule    string   `json:"rule"`
	Kind    string   `json:"kind"`
	Input   string   `json:"input"`
	Secrets []string `json:"secrets"`
	Path    *string  `json:"path"`
}

type dump struct {
	Revision string   `json:"revision"`
	Rules    int      `json:"rules"`
	Tests    []record `json:"tests"`
}

func kind(test config.RuleTest) string {
	component := test.Mode == "match"
	switch {
	case len(test.Expect) > 0 && component:
		return "MatchComponent"
	case len(test.Expect) > 0:
		return "Match"
	case component:
		return "NoMatchComponent"
	default:
		return "NoMatch"
	}
}

func path(rule config.Rule, test config.RuleTest) (*string, error) {
	var found *string
	for key, value := range test.Attributes {
		if key != "path" {
			return nil, fmt.Errorf("a test of rule %s sets the attribute %q, which the dump does not carry", rule.ID, key)
		}
		found = &value
	}
	return found, nil
}

func collect(out []record, rule config.Rule) ([]record, error) {
	for _, test := range rule.Tests {
		secrets := make([]string, 0, len(test.Expect))
		for _, expected := range test.Expect {
			secrets = append(secrets, expected.Secret)
		}
		attribute, err := path(rule, test)
		if err != nil {
			return nil, err
		}
		out = append(out, record{Rule: rule.ID, Kind: kind(test), Input: test.Input, Secrets: secrets, Path: attribute})
	}
	return out, nil
}

func revision() (string, error) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "", fmt.Errorf("the build carries no build information")
	}
	for _, setting := range info.Settings {
		if setting.Key == "vcs.revision" && setting.Value != "" {
			return setting.Value, nil
		}
	}
	return "", fmt.Errorf("the build carries no revision: build it with go run -buildvcs=true inside a git checkout")
}

func run() error {
	commit, err := revision()
	if err != nil {
		return err
	}
	cfg, err := rulebuilder.Config()
	if err != nil {
		return err
	}
	tests := []record{}
	for _, rule := range cfg.Rules {
		if tests, err = collect(tests, rule); err != nil {
			return err
		}
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	return encoder.Encode(dump{Revision: commit, Rules: len(cfg.Rules), Tests: tests})
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
