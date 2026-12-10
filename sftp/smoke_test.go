package sftp

import (
	"bytes"
	"testing"
)

func TestSmoke(t *testing.T) {
	t.Parallel()
	srv := start(t, testTree(), nil)
	f := dialTo(t, srv, "/")
	b, err := f.ReadFile("hello.txt")
	if err != nil || string(b) != "hello, world\n" {
		t.Fatalf("ReadFile = %q, %v", b, err)
	}
	b, err = f.ReadFile("big.bin")
	if err != nil || !bytes.Equal(b, content(1, 1<<20+12345)) {
		t.Fatalf("big ReadFile: %d, %v", len(b), err)
	}
	es, err := f.ReadDir("music")
	if err != nil || len(es) != 3 {
		t.Fatalf("ReadDir = %v, %v", es, err)
	}
}
