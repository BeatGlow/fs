package ftp

import (
	"maps"
	"testing"

	"github.com/BeatGlow/fs/ftp/internal/list"
)

func TestInfoSysFacts(t *testing.T) {
	t.Parallel()
	e, err := list.ParseMLSDLine("Type=file;Size=3;x-Extra=v; a.mp3")
	if err != nil {
		t.Fatal(err)
	}
	fi := newInfo("a.mp3", e)
	a, ok := fi.Sys().(*Attr)
	if !ok {
		t.Fatalf("Sys() is %T, want *Attr", fi.Sys())
	}
	want := map[string]string{"type": "file", "size": "3", "x-extra": "v"}
	if !maps.Equal(a.Facts, want) {
		t.Errorf("Facts = %v, want %v", a.Facts, want)
	}
	// Each call returns its own map.
	a.Facts["type"] = "dir"
	if b := fi.Sys().(*Attr); b.Facts["type"] != "file" {
		t.Errorf("Sys() shares its Facts map between calls: %v", b.Facts)
	}
	if l := newInfo("b", list.Entry{Name: "b"}); l.Sys().(*Attr).Facts != nil {
		t.Error("Facts of a non-MLSD entry is not nil")
	}
}
