package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func readEntries(t *testing.T, path string) []Entry {
	t.Helper()

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	var out []Entry

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var e Entry
		if err := json.Unmarshal(scanner.Bytes(), &e); err != nil {
			t.Fatalf("line is not valid JSON: %v", err)
		}

		out = append(out, e)
	}

	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}

	return out
}

func TestLog_ChainsEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")

	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	first, err := l.Record(Entry{Resource: "a", Action: ActionAlerted})
	if err != nil {
		t.Fatal(err)
	}

	second, err := l.Record(Entry{Resource: "a", Action: ActionReverted, Detail: "ok"})
	if err != nil {
		t.Fatal(err)
	}

	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	if first.PrevHash != "genesis" {
		t.Errorf("first entry prev_hash = %q, want genesis", first.PrevHash)
	}

	if second.PrevHash != first.Hash {
		t.Errorf("second entry prev_hash = %q, want first hash %q", second.PrevHash, first.Hash)
	}

	entries := readEntries(t, path)
	if len(entries) != 2 {
		t.Fatalf("log has %d entries, want 2", len(entries))
	}

	if err := Verify(entries); err != nil {
		t.Errorf("Verify: %v", err)
	}
}

func TestLog_ContinuesChainAfterRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")

	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := l.Record(Entry{Resource: "a", Action: ActionAlerted}); err != nil {
		t.Fatal(err)
	}

	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	l2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()

	if _, err := l2.Record(Entry{Resource: "a", Action: ActionReverted}); err != nil {
		t.Fatal(err)
	}

	if err := Verify(readEntries(t, path)); err != nil {
		t.Errorf("chain broken after reopen: %v", err)
	}
}

func TestVerify_DetectsTampering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")

	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := l.Record(Entry{Resource: "a", Action: ActionAlerted, Detail: "kept"}); err != nil {
		t.Fatal(err)
	}

	if _, err := l.Record(Entry{Resource: "b", Action: ActionReverted}); err != nil {
		t.Fatal(err)
	}

	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	entries := readEntries(t, path)

	// An edited line no longer matches its recorded hash
	entries[0].Detail = "forged"
	if err := Verify(entries); err == nil {
		t.Error("Verify accepted an edited entry")
	}

	// A deleted line leaves a dangling prev_hash
	if err := Verify(entries[1:]); err == nil {
		t.Error("Verify accepted a deleted entry")
	}
}

func TestLog_AppendOnlyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")

	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := l.Record(Entry{Resource: "a", Action: ActionAlerted}); err != nil {
		t.Fatal(err)
	}

	// A second log over the same file appends rather than truncating
	l2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := l2.Record(Entry{Resource: "a", Action: ActionReverted}); err != nil {
		t.Fatal(err)
	}

	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	if err := l2.Close(); err != nil {
		t.Fatal(err)
	}

	if got := len(readEntries(t, path)); got != 2 {
		t.Errorf("log has %d entries, want 2", got)
	}
}
