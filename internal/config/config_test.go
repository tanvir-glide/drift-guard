package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	const ssh = `
  - type: "ssh_config"
    id: "sshd"
    path: "/etc/ssh/sshd_config"
    checks:
      - parameter: "PermitRootLogin"
        desired: "no"
`

	const sshHead = "version: \"1.0\"\nresources:\n  - type: \"ssh_config\"\n    id: \"a\"\n    path: \"/etc/ssh/sshd_config\"\n    checks:\n"

	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "valid ssh resource",
			yaml: "version: \"1.0\"\nresources:" + ssh,
		},
		{
			name:    "unsupported version",
			yaml:    "version: \"2.0\"\nresources:" + ssh,
			wantErr: "unsupported version",
		},
		{
			name:    "no resources",
			yaml:    "version: \"1.0\"\nresources: []\n",
			wantErr: "no resources",
		},
		{
			name:    "duplicate id",
			yaml:    "version: \"1.0\"\nresources:" + ssh + ssh,
			wantErr: "duplicate id",
		},
		{
			name:    "unknown type",
			yaml:    "version: \"1.0\"\nresources:\n  - type: \"cron\"\n    id: \"x\"\n",
			wantErr: "unknown type",
		},
		{
			name:    "missing id",
			yaml:    "version: \"1.0\"\nresources:\n  - type: \"port\"\n    port: 22\n    protocol: \"tcp\"\n    desired_state: \"listening\"\n",
			wantErr: "id is required",
		},
		{
			name:    "relative ssh path",
			yaml:    "version: \"1.0\"\nresources:\n  - type: \"ssh_config\"\n    id: \"a\"\n    path: \"sshd_config\"\n    checks:\n      - parameter: \"A\"\n        desired: \"b\"\n",
			wantErr: "must be absolute",
		},
		{
			name:    "ssh without checks",
			yaml:    "version: \"1.0\"\nresources:\n  - type: \"ssh_config\"\n    id: \"a\"\n    path: \"/etc/ssh/sshd_config\"\n",
			wantErr: "at least one check",
		},
		{
			name:    "ssh parameter with injected newline",
			yaml:    sshHead + `      - parameter: "A\nMatch all"` + "\n        desired: \"b\"\n",
			wantErr: "not a valid sshd keyword",
		},
		{
			name:    "ssh desired with newline",
			yaml:    sshHead + `      - parameter: "A"` + "\n" + `        desired: "b\nPermitRootLogin yes"` + "\n",
			wantErr: "control characters",
		},
		{
			name:    "ssh Match parameter",
			yaml:    sshHead + `      - parameter: "match"` + "\n        desired: \"all\"\n",
			wantErr: "Match blocks",
		},
		{
			name:    "ssh duplicate parameter",
			yaml:    sshHead + `      - parameter: "A"` + "\n        desired: \"b\"\n" + `      - parameter: "a"` + "\n        desired: \"c\"\n",
			wantErr: "listed twice",
		},
		{
			name:    "port out of range",
			yaml:    "version: \"1.0\"\nresources:\n  - type: \"port\"\n    id: \"p\"\n    port: 70000\n    protocol: \"tcp\"\n    desired_state: \"listening\"\n",
			wantErr: "out of range",
		},
		{
			name:    "bad protocol",
			yaml:    "version: \"1.0\"\nresources:\n  - type: \"port\"\n    id: \"p\"\n    port: 22\n    protocol: \"icmp\"\n    desired_state: \"listening\"\n",
			wantErr: "must be tcp or udp",
		},
		{
			name:    "bad firewall action",
			yaml:    "version: \"1.0\"\nresources:\n  - type: \"firewall\"\n    id: \"f\"\n    backend: \"iptables\"\n    rules:\n      - chain: \"INPUT\"\n        protocol: \"tcp\"\n        port: 22\n        action: \"ALLOW\"\n",
			wantErr: "must be ACCEPT, DROP or REJECT",
		},
		{
			name:    "unsupported firewall backend",
			yaml:    "version: \"1.0\"\nresources:\n  - type: \"firewall\"\n    id: \"f\"\n    backend: \"pf\"\n    rules:\n      - chain: \"INPUT\"\n        protocol: \"tcp\"\n        port: 22\n        action: \"ACCEPT\"\n",
			wantErr: "not supported",
		},
		{
			name:    "unknown field is rejected",
			yaml:    "version: \"1.0\"\nresources:\n  - type: \"port\"\n    id: \"p\"\n    prot: 22\n",
			wantErr: "field prot not found",
		},
		{
			name:    "malformed yaml",
			yaml:    "version: [",
			wantErr: "parse rulebook",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rb, err := Parse([]byte(tt.yaml))

			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}

				if rb == nil {
					t.Fatal("expected rulebook, got nil")
				}

				return
			}

			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.wantErr)
			}

			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("expected error containing %q, got %q", tt.wantErr, err.Error())
			}
		})
	}
}

func TestLoad(t *testing.T) {
	tests := []struct {
		name    string
		path    func(t *testing.T) string
		wantErr bool
	}{
		{
			name: "valid fixture",
			path: func(t *testing.T) string {
				return filepath.Join("..", "..", "testdata", "valid.yaml")
			},
		},
		{
			name: "example rulebook",
			path: func(t *testing.T) string {
				return filepath.Join("..", "..", "configs", "example.yaml")
			},
		},
		{
			name: "missing file",
			path: func(t *testing.T) string {
				return filepath.Join(t.TempDir(), "nope.yaml")
			},
			wantErr: true,
		},
		{
			name: "invalid content",
			path: func(t *testing.T) string {
				p := filepath.Join(t.TempDir(), "bad.yaml")

				err := os.WriteFile(p, []byte("version: \"9\"\n"), 0o600)
				if err != nil {
					t.Fatal(err)
				}

				return p
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(tt.path(t))

			if (err != nil) != tt.wantErr {
				t.Fatalf("wantErr=%v, got err=%v", tt.wantErr, err)
			}
		})
	}
}

func TestRulebook_WatchPathsAndIndex(t *testing.T) {
	rb, err := Load(filepath.Join("..", "..", "testdata", "valid.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	wantPaths := []string{"/etc/ssh/sshd_config"}

	if got := rb.WatchPaths(); !reflect.DeepEqual(got, wantPaths) {
		t.Errorf("WatchPaths: want %v, got %v", wantPaths, got)
	}

	wantIndex := map[string][]string{
		"/etc/ssh/sshd_config": {"sshd_config", "sshd_config_extra"},
	}

	if got := rb.ResourceIDsByPath(); !reflect.DeepEqual(got, wantIndex) {
		t.Errorf("ResourceIDsByPath: want %v, got %v", wantIndex, got)
	}
}

func TestParse_Modes(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "1.1 with defaults and per-resource modes",
			yaml: `version: "1.1"
defaults:
  mode: alert
resources:
  - type: port
    id: p1
    mode: enforce
    port: 22
    protocol: tcp
    desired_state: listening
`,
		},
		{
			name: "1.0 without modes still parses",
			yaml: `version: "1.0"
resources:
  - type: port
    id: p1
    port: 22
    protocol: tcp
    desired_state: listening
`,
		},
		{
			name:    "1.0 rejects defaults.mode",
			wantErr: `defaults.mode requires version "1.1"`,
			yaml: `version: "1.0"
defaults:
  mode: enforce
resources:
  - type: port
    id: p1
    port: 22
    protocol: tcp
    desired_state: listening
`,
		},
		{
			name:    "1.0 rejects per-resource mode",
			wantErr: `mode requires version "1.1"`,
			yaml: `version: "1.0"
resources:
  - type: port
    id: p1
    mode: enforce
    port: 22
    protocol: tcp
    desired_state: listening
`,
		},
		{
			name:    "unknown mode",
			wantErr: `mode "green" must be dry-run, alert or enforce`,
			yaml: `version: "1.1"
resources:
  - type: port
    id: p1
    mode: green
    port: 22
    protocol: tcp
    desired_state: listening
`,
		},
		{
			name:    "unknown default mode",
			wantErr: `defaults.mode "yes" must be dry-run, alert or enforce`,
			yaml: `version: "1.1"
defaults:
  mode: yes
resources:
  - type: port
    id: p1
    port: 22
    protocol: tcp
    desired_state: listening
`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rb, err := Parse([]byte(tt.yaml))

			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
				}

				return
			}

			if err != nil {
				t.Fatalf("Parse: %v", err)
			}

			want := DefaultMode
			if rb.Resources[0].Mode != "" {
				want = rb.Resources[0].Mode
			} else if rb.Defaults.Mode != "" {
				want = rb.Defaults.Mode
			}

			if got := rb.EffectiveMode(rb.Resources[0]); got != want {
				t.Errorf("EffectiveMode = %q, want %q", got, want)
			}
		})
	}
}

func TestRulebook_EffectiveMode(t *testing.T) {
	rb := &Rulebook{
		Version:  SupportedVersion11,
		Defaults: Defaults{Mode: ModeAlert},
		Resources: []Resource{
			{Type: TypePort, ID: "override", Mode: ModeEnforce},
			{Type: TypePort, ID: "inherited"},
		},
	}

	tests := []struct {
		id   string
		want string
	}{
		{"override", ModeEnforce},
		{"inherited", ModeAlert},
	}

	for _, tt := range tests {
		var r Resource

		for _, res := range rb.Resources {
			if res.ID == tt.id {
				r = res
			}
		}

		if got := rb.EffectiveMode(r); got != tt.want {
			t.Errorf("%s: EffectiveMode = %q, want %q", tt.id, got, tt.want)
		}
	}

	// No defaults anywhere: the safe mode wins
	empty := &Rulebook{Version: SupportedVersion11, Resources: []Resource{{Type: TypePort, ID: "p"}}}
	if got := empty.EffectiveMode(empty.Resources[0]); got != DefaultMode {
		t.Errorf("EffectiveMode = %q, want default %q", got, DefaultMode)
	}
}
