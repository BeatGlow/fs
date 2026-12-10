package list

import (
	"fmt"
	"maps"
	"runtime"
	"strings"
	"testing"
)

func TestFactMap(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want map[string]string
	}{
		{name: "plain", in: "type=file;size=3; a", want: map[string]string{"type": "file", "size": "3"}},
		{name: "case and duplicates", in: "Type=dir;UNIX.mode=755;type=file; a", want: map[string]string{"type": "file", "unix.mode": "755"}},
		{name: "empty value", in: "x-y=;type=file; a", want: map[string]string{"x-y": "", "type": "file"}},
		{name: "no facts", in: " a", want: map[string]string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e, err := ParseMLSDLine(tt.in)
			if err != nil {
				t.Fatal(err)
			}
			if got := e.FactMap(); !maps.Equal(got, tt.want) {
				t.Errorf("FactMap = %v, want %v", got, tt.want)
			}
		})
	}
	if m := (Entry{Name: "x"}).FactMap(); m != nil {
		t.Errorf("FactMap of a LIST entry = %v, want nil", m)
	}
}

// TestParseMLSDMemory checks that the entries of a listing with many facts
// per line hold on to a bounded multiple of the listing, not a map each.
// The data slice itself is allocated before the first reading.
func TestParseMLSDMemory(t *testing.T) {
	var line strings.Builder
	line.WriteString("type=file;size=1;")
	for i := range maxFacts - 2 {
		fmt.Fprintf(&line, "f%02d=1;", i)
	}
	line.WriteString(" name\n")
	const n = 100000
	data := []byte(strings.Repeat(line.String(), n))

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	ents, skipped, err := ParseMLSD(data, n)
	runtime.GC()
	runtime.ReadMemStats(&after)
	if err != nil || skipped != 0 || len(ents) != n {
		t.Fatalf("ParseMLSD = %d entries, %d skipped, %v", len(ents), skipped, err)
	}
	// The entries are still live here, so the heap growth is what they
	// hold on to.
	held := after.HeapAlloc - before.HeapAlloc
	if limit := 3 * uint64(len(data)); held > limit {
		t.Errorf("ParseMLSD holds %d bytes for %d bytes of data, want at most %d", held, len(data), limit)
	}
	runtime.KeepAlive(ents)
}

func FuzzParseMLSDLine(f *testing.F) {
	for _, s := range []string{"type=file;size=1; a", " a", "x=;;=y; a", "TYPE=dir;Modify=20260101000000; a b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, line string) {
		e, err := ParseMLSDLine(line)
		if err != nil {
			return
		}
		if m := e.FactMap(); len(m) > maxFacts {
			t.Fatalf("FactMap has %d facts, limit %d", len(m), maxFacts)
		}
	})
}
