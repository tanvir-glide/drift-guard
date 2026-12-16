package resources

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/tanvir-glide/drift-guard/internal/config"
	"github.com/tanvir-glide/drift-guard/internal/engine"
)

// tcpListenState is the /proc/net/tcp state code for LISTEN.
const tcpListenState = "0A"

// Port guards the listening state of a TCP or UDP port by reading
// /proc/net. Automatic reversion is deliberately not supported: starting
// or stopping the process behind a port is a policy decision drift-guard
// cannot make from a port number alone.
type Port struct {
	id       string
	port     int
	protocol string // "tcp" or "udp"
	desired  string // "listening" or "closed"
	procNet  string // procfs network dir, overridable for tests
}

// NewPort builds a Port from a validated rulebook entry. Field
// constraints (port range, protocol, desired state) are enforced by
// config.Resource.validatePort, the single validation layer
func NewPort(r config.Resource) (engine.Resource, error) {
	return &Port{
		id:       r.ID,
		port:     r.Port,
		protocol: r.Protocol,
		desired:  r.DesiredState,
		procNet:  "/proc/net",
	}, nil
}

// ID returns the rulebook identifier.
func (p *Port) ID() string { return p.id }

// Type returns the rulebook type.
func (p *Port) Type() string { return config.TypePort }

// Check reports drift when the port's listening state does not match the
// baseline.
func (p *Port) Check() (engine.Drift, error) {
	listening, err := p.isListening()
	if err != nil {
		return engine.Drift{}, err
	}

	wantListening := p.desired == config.DesiredListening
	if listening == wantListening {
		return engine.Drift{}, nil
	}

	return engine.Drift{
		Resource: p.id,
		Current:  stateLabel(listening),
		Desired:  p.desired,
		Severity: engine.SeverityHigh,
	}, nil
}

// Revert is not supported. Port state is controlled by whichever service
// (or attacker) opened or closed it, and drift-guard cannot safely decide
// which service to start or kill from a port number alone.
func (p *Port) Revert() error {
	return fmt.Errorf(
		"port %s: automatic reversion is not supported: manage %s/%d with the service that owns it",
		p.id, p.protocol, p.port,
	)
}

func (p *Port) isListening() (bool, error) {
	files := []string{filepath.Join(p.procNet, p.protocol)}

	if v6 := filepath.Join(p.procNet, p.protocol+"6"); fileExists(v6) {
		files = append(files, v6)
	}

	for _, path := range files {
		found, err := p.scan(path)
		if err != nil {
			return false, err
		}

		if found {
			return true, nil
		}
	}

	return false, nil
}

func (p *Port) scan(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)

	// Skip the header line. An empty file simply means "no sockets".
	if !scanner.Scan() {
		return false, scanner.Err()
	}

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}

		// fields[1] is "HEX_IP:HEX_PORT", fields[3] is the state code.
		colon := strings.IndexByte(fields[1], ':')
		if colon < 0 {
			continue
		}

		port, err := strconv.ParseUint(fields[1][colon+1:], 16, 32)
		if err != nil || int(port) != p.port {
			continue
		}

		if p.protocol == "tcp" && !strings.EqualFold(fields[3], tcpListenState) {
			// A TCP socket exists but is not accepting new connections.
			continue
		}

		// For UDP, any bound socket counts as listening.
		return true, nil
	}

	return false, scanner.Err()
}

func stateLabel(listening bool) string {
	if listening {
		return config.DesiredListening
	}

	return config.DesiredClosed
}
