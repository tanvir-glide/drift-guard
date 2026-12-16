// Package audit writes the append-only audit log: one JSON object per
// line, describing every decision drift-guard makes and action it takes.
//
// Entries are hash-chained: each entry records the hash of the previous
// one, so silently editing or deleting a line is detectable with Verify.
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// Actions recorded in Entry.Action
const (
	ActionDryRun        = "dry-run"        // drift found, would revert, did not touch
	ActionAlerted       = "alerted"        // drift found, operator must act
	ActionRevertStarted = "revert_started" // written immediately before a revert
	ActionReverted      = "reverted"       // revert succeeded
	ActionRevertFailed  = "revert_failed"  // revert returned an error
	ActionRefused       = "refused"        // safety layer declined the revert
)

// Entry is one line of the audit log.
// Current and Desired are the resource's own view of the drift, so they
// double as the pre-revert record of what the system looked like
type Entry struct {
	Time     time.Time `json:"time"`
	Resource string    `json:"resource"`
	Type     string    `json:"type,omitempty"`
	Mode     string    `json:"mode,omitempty"`
	Severity string    `json:"severity,omitempty"`
	Action   string    `json:"action"`
	Detail   string    `json:"detail,omitempty"`
	Current  any       `json:"current,omitempty"`
	Desired  any       `json:"desired,omitempty"`

	// Hash chain: PrevHash is the Hash of the previous entry, "genesis"
	// for the first line of a fresh log
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
}

// digest returns the chain hash of e given the previous entry's hash
func (e Entry) digest(prev string) string {
	e.PrevHash = prev
	e.Hash = ""

	data, err := json.Marshal(e)
	if err != nil {
		// Entry holds only strings, times and JSON round-trippable anys
		panic(fmt.Sprintf("audit: entry cannot be marshalled: %v", err))
	}

	sum := sha256.Sum256(data)

	return hex.EncodeToString(sum[:])
}

// Verify reports whether the chain from the first entry to the last is
// intact. An empty log is intact
func Verify(entries []Entry) error {
	prev := "genesis"

	for i, e := range entries {
		if e.PrevHash != prev {
			return fmt.Errorf("entry %d: prev_hash mismatch", i)
		}

		if e.Hash != e.digest(prev) {
			return fmt.Errorf("entry %d: hash mismatch", i)
		}

		prev = e.Hash
	}

	return nil
}

// Log is an append-only audit log backed by a file
type Log struct {
	mu   sync.Mutex
	f    *os.File
	prev string
}

// Open creates or appends to the audit log at path. On restart the hash
// chain continues from the last recorded entry, so a rotated or deleted
// file breaks verification rather than hiding it
func Open(path string) (*Log, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: open %s: %w", path, err)
	}

	prev, err := lastHash(path)
	if err != nil {
		_ = f.Close()

		return nil, err
	}

	return &Log{f: f, prev: prev}, nil
}

// lastHash scans an existing log for the hash of its final entry
func lastHash(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "genesis", nil
		}

		return "", fmt.Errorf("audit: read %s: %w", path, err)
	}
	defer f.Close()

	last := "genesis"

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var e Entry
		if json.Unmarshal(scanner.Bytes(), &e) == nil && e.Hash != "" {
			last = e.Hash
		}
	}

	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("audit: scan %s: %w", path, err)
	}

	return last, nil
}

// Record appends e to the log, filling in the time and hash chain. It
// returns the entry as written
func (l *Log) Record(e Entry) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if e.Time.IsZero() {
		e.Time = time.Now()
	}

	e.PrevHash = l.prev
	e.Hash = e.digest(l.prev)

	line, err := json.Marshal(e)
	if err != nil {
		return Entry{}, fmt.Errorf("audit: marshal: %w", err)
	}

	if _, err := l.f.Write(append(line, '\n')); err != nil {
		return Entry{}, fmt.Errorf("audit: write: %w", err)
	}

	l.prev = e.Hash

	return e, nil
}

// Close flushes and closes the underlying file
func (l *Log) Close() error {
	return l.f.Close()
}
