package resources

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/tanvir-glide/drift-guard/internal/config"
	"github.com/tanvir-glide/drift-guard/internal/engine"
)

// firewallFake is an in-memory iptables. present tracks which rules exist;
// -C returns 0/1 based on that, and -A adds to it. Any other action or a
// preset err surfaces as a runner error.
type firewallFake struct {
	present map[string]bool
	calls   []string
	err     error
}

func (f *firewallFake) Run(name string, args ...string) (int, []byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))

	if f.err != nil {
		return -1, nil, f.err
	}

	if name != "iptables" || len(args) < 8 {
		return -1, nil, fmt.Errorf("unexpected command %q %v", name, args)
	}

	chain, proto := args[1], args[3]
	port, _ := strconv.Atoi(args[5])
	action := args[7]
	key := chain + "/" + proto + "/" + strconv.Itoa(port) + "/" + action

	switch args[0] {
	case "-C":
		if f.present[key] {
			return 0, nil, nil
		}
		return 1, []byte("iptables: Bad rule (does a matching rule exist in that chain?)."), nil
	case "-A":
		f.present[key] = true
		return 0, nil, nil
	default:
		return -1, nil, fmt.Errorf("unexpected action %q", args[0])
	}
}

func newFirewallForTest(t *testing.T, fake *firewallFake, rules ...config.FirewallRule) *Firewall {
	t.Helper()

	fw, err := newFirewall(config.Resource{
		Type: config.TypeFirewall, ID: "fw", Backend: "iptables", Rules: rules,
	}, fake)
	if err != nil {
		t.Fatalf("newFirewall: %v", err)
	}

	return fw
}

var (
	sshRule = config.FirewallRule{Chain: "INPUT", Protocol: "tcp", Port: 22, Action: "ACCEPT"}
	webRule = config.FirewallRule{Chain: "INPUT", Protocol: "tcp", Port: 443, Action: "ACCEPT"}
)

func TestFirewall_Check(t *testing.T) {
	tests := []struct {
		name      string
		rules     []config.FirewallRule
		present   []config.FirewallRule
		wantDrift bool
		wantCur   []string
	}{
		{
			name:    "all rules present",
			rules:   []config.FirewallRule{sshRule, webRule},
			present: []config.FirewallRule{sshRule, webRule},
		},
		{
			name:      "one rule missing",
			rules:     []config.FirewallRule{sshRule, webRule},
			present:   []config.FirewallRule{sshRule},
			wantDrift: true,
			wantCur:   []string{"INPUT -p tcp --dport 443 -j ACCEPT"},
		},
		{
			name:      "all rules missing",
			rules:     []config.FirewallRule{sshRule, webRule},
			present:   nil,
			wantDrift: true,
			wantCur: []string{
				"INPUT -p tcp --dport 22 -j ACCEPT",
				"INPUT -p tcp --dport 443 -j ACCEPT",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &firewallFake{present: map[string]bool{}}
			for _, r := range tt.present {
				fake.present[fmt.Sprintf("%s/%s/%d/%s", r.Chain, r.Protocol, r.Port, r.Action)] = true
			}

			d, err := newFirewallForTest(t, fake, tt.rules...).Check()
			if err != nil {
				t.Fatalf("Check: %v", err)
			}

			if d.Drifted() != tt.wantDrift {
				t.Fatalf("Drifted = %v, want %v (drift=%+v)", d.Drifted(), tt.wantDrift, d)
			}

			if !tt.wantDrift {
				return
			}

			got, _ := d.Current.([]string)
			if !equalStrings(got, tt.wantCur) {
				t.Errorf("Current = %v, want %v", got, tt.wantCur)
			}

			if d.Severity != engine.SeverityCritical {
				t.Errorf("Severity = %q, want %q", d.Severity, engine.SeverityCritical)
			}
		})
	}
}

func TestFirewall_Check_RunnerError(t *testing.T) {
	fake := &firewallFake{present: map[string]bool{}, err: errors.New("no such binary")}

	_, err := newFirewallForTest(t, fake, sshRule).Check()
	if err == nil {
		t.Fatal("expected runner error to surface")
	}
}

type deniedRunner struct{}

func (deniedRunner) Run(string, ...string) (int, []byte, error) {
	return 1, []byte("iptables: Permission denied (you must be root).\n"), nil
}

func TestFirewall_Revert(t *testing.T) {
	tests := []struct {
		name    string
		present []config.FirewallRule
		wantAdd []string
	}{
		{
			name:    "adds only missing rules",
			present: []config.FirewallRule{sshRule},
			wantAdd: []string{"INPUT -p tcp --dport 443 -j ACCEPT"},
		},
		{
			name:    "adds all when none present",
			present: nil,
			wantAdd: []string{
				"INPUT -p tcp --dport 22 -j ACCEPT",
				"INPUT -p tcp --dport 443 -j ACCEPT",
			},
		},
		{
			name:    "adds nothing when all present",
			present: []config.FirewallRule{sshRule, webRule},
			wantAdd: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &firewallFake{present: map[string]bool{}}
			for _, r := range tt.present {
				fake.present[fmt.Sprintf("%s/%s/%d/%s", r.Chain, r.Protocol, r.Port, r.Action)] = true
			}

			err := newFirewallForTest(t, fake, sshRule, webRule).Revert()
			if err != nil {
				t.Fatalf("Revert: %v", err)
			}

			var added []string
			for _, c := range fake.calls {
				if rest, ok := strings.CutPrefix(c, "iptables -A "); ok {
					added = append(added, rest)
				}
			}

			if !equalStrings(added, tt.wantAdd) {
				t.Errorf("adds = %v, want %v", added, tt.wantAdd)
			}
		})
	}
}

func TestFirewall_Revert_IsIdempotent(t *testing.T) {
	fake := &firewallFake{present: map[string]bool{}}
	fw := newFirewallForTest(t, fake, sshRule, webRule)

	if err := fw.Revert(); err != nil {
		t.Fatalf("first Revert: %v", err)
	}

	if err := fw.Revert(); err != nil {
		t.Fatalf("second Revert: %v", err)
	}

	var adds int
	for _, c := range fake.calls {
		if strings.HasPrefix(c, "iptables -A ") {
			adds++
		}
	}

	if adds != 2 {
		t.Errorf("iptables -A called %d times, want 2 (one per rule)", adds)
	}
}

func TestFirewall_Revert_RunnerError(t *testing.T) {
	fake := &firewallFake{present: map[string]bool{}, err: errors.New("boom")}

	err := newFirewallForTest(t, fake, sshRule).Revert()
	if err == nil {
		t.Fatal("expected runner error to surface")
	}
}

func TestFirewall_Contract(t *testing.T) {
	testResourceContract(t, func(t *testing.T) engine.Resource {
		fake := &firewallFake{present: map[string]bool{}}

		return newFirewallForTest(t, fake, sshRule, webRule)
	})
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}

	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}

	return true
}
