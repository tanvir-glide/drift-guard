package resources

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"

	"github.com/tanvir-glide/drift-guard/internal/config"
	"github.com/tanvir-glide/drift-guard/internal/engine"
)

// commandRunner abstracts exec so firewall tests can fake iptables
type commandRunner interface {
	Run(name string, args ...string) (exitCode int, stderr []byte, err error)
}

type execRunner struct{}

func (execRunner) Run(name string, args ...string) (int, []byte, error) {
	var stderr bytes.Buffer

	cmd := exec.Command(name, args...)
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err == nil {
		return 0, stderr.Bytes(), nil
	}

	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), stderr.Bytes(), nil
	}

	return -1, stderr.Bytes(), fmt.Errorf("run %s: %w", name, err)
}

// Firewall guards a set of iptables rules. Presence is checked with
// iptables -C and missing rules are appended with iptables -A
//
// Rules are appended, never inserted at a specific position, because the
// rulebook does not express ordering. An existing rule is never rewritten,
// so an admin's deliberate re-ordering survives
type Firewall struct {
	id     string
	rules  []config.FirewallRule
	runner commandRunner
}

// NewFirewall builds a Firewall from a validated rulebook entry, using
// the real iptables binary. Backend and rule constraints are enforced by
// config.Resource.validateFirewall, the single validation layer
func NewFirewall(r config.Resource) (engine.Resource, error) {
	return newFirewall(r, execRunner{})
}

func newFirewall(r config.Resource, runner commandRunner) (*Firewall, error) {
	return &Firewall{
		id:     r.ID,
		rules:  r.Rules,
		runner: runner,
	}, nil
}

// ID returns the rulebook identifier.
func (f *Firewall) ID() string { return f.id }

// Type returns the rulebook type.
func (f *Firewall) Type() string { return config.TypeFirewall }

// Check reports every baseline rule that is not currently present.
func (f *Firewall) Check() (engine.Drift, error) {
	var missing []config.FirewallRule

	for _, rule := range f.rules {
		ok, err := f.exists(rule)
		if err != nil {
			return engine.Drift{}, err
		}

		if !ok {
			missing = append(missing, rule)
		}
	}

	if len(missing) == 0 {
		return engine.Drift{}, nil
	}

	// Current lists the rules absent from the live table; Desired shows
	// the full baseline Revert is driving toward
	return engine.Drift{
		Resource: f.id,
		Current:  formatRules(missing),
		Desired:  formatRules(f.rules),
		Severity: engine.SeverityCritical,
	}, nil
}

// Revert appends each missing rule. Rules that are already present are
// left alone, so Revert is idempotent.
//
// Revert re-checks each rule with "-C" rather than trusting an earlier
// Check result: Check and Revert may run at different times (and, from
// M4, with the safety layer and audit log in between), so a rule can
// appear or vanish in the gap. The extra "-C" is a few microseconds and
// keeps Revert correct on its own.
func (f *Firewall) Revert() error {
	for _, rule := range f.rules {
		ok, err := f.exists(rule)
		if err != nil {
			return err
		}

		if ok {
			continue
		}

		if err := f.append(rule); err != nil {
			return err
		}
	}

	return nil
}

func (f *Firewall) exists(rule config.FirewallRule) (bool, error) {
	code, stderr, err := f.runner.Run("iptables", ruleArgs("-C", rule)...)
	if err != nil {
		return false, fmt.Errorf("iptables -C: %w", err)
	}

	switch code {
	case 0:
		return true, nil
	case 1:
		// iptables -C exits 1 both for "no matching rule" and for some
		// errors. Only the former means the rule is missing.
		if isNoMatch(stderr) {
			return false, nil
		}

		return false, fmt.Errorf("iptables -C: %s", strings.TrimSpace(string(stderr)))
	default:
		return false, fmt.Errorf("iptables -C exited %d: %s", code, strings.TrimSpace(string(stderr)))
	}
}

func (f *Firewall) append(rule config.FirewallRule) error {
	code, stderr, err := f.runner.Run("iptables", ruleArgs("-A", rule)...)
	if err != nil {
		return fmt.Errorf("iptables -A: %w", err)
	}

	if code != 0 {
		return fmt.Errorf("iptables -A exited %d: %s", code, strings.TrimSpace(string(stderr)))
	}

	return nil
}

// isNoMatch reports whether stderr is iptables -C's "rule not found"
// message rather than a real error.
func isNoMatch(stderr []byte) bool {
	s := strings.ToLower(string(stderr))

	return strings.Contains(s, "does a matching rule exist") ||
		strings.Contains(s, "bad rule")
}

// ruleArgs builds the argument vector for a single-rule invocation of
// iptables. action is one of "-C", "-A".
func ruleArgs(action string, r config.FirewallRule) []string {
	return []string{
		action, r.Chain,
		"-p", r.Protocol,
		"--dport", strconv.Itoa(r.Port),
		"-j", r.Action,
	}
}

// formatRules renders rules for logs and Drift.Current/Desired.
func formatRules(rules []config.FirewallRule) []string {
	out := make([]string, len(rules))

	for i, r := range rules {
		out[i] = fmt.Sprintf("%s -p %s --dport %d -j %s", r.Chain, r.Protocol, r.Port, r.Action)
	}

	return out
}
