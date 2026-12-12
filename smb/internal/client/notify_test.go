package client

import (
	"slices"
	"testing"

	"github.com/BeatGlow/fs"
	"github.com/BeatGlow/fs/smb/internal/wire"
)

func TestNotifyPath(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   string
		want string
		ok   bool
	}{
		{"file", "a.txt", "a.txt", true},
		{"nested", `a\b\c.txt`, "a/b/c.txt", true},
		{"unicode", `ünï\😀`, "ünï/😀", true},
		{"empty", "", "", false},
		{"dot", ".", "", false},
		{"dot element", `a\.\b`, "", false},
		{"parent", `..\x`, "", false},
		{"parent in the middle", `a\..\b`, "", false},
		{"absolute", `\a`, "", false},
		{"slash absolute", "/a", "", false},
		{"drive", `C:\a`, "", false},
		{"stream", "a:stream", "", false},
		{"NUL", "a\x00b", "", false},
		{"trailing separator", `a\`, "", false},
		{"double separator", `a\\b`, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := notifyPath(tt.in)
			if got != tt.want || ok != tt.ok {
				t.Errorf("notifyPath(%q) = %q, %v; want %q, %v", tt.in, got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestChanges(t *testing.T) {
	t.Parallel()
	const (
		added   = wire.NotifyActionAdded
		removed = wire.NotifyActionRemoved
		mod     = wire.NotifyActionModified
		oldName = wire.NotifyActionRenamedOld
		newName = wire.NotifyActionRenamedNew
	)
	e := func(action uint32, name string) wire.NotifyEntry { return wire.NotifyEntry{Action: action, Name: name} }
	tests := []struct {
		name string
		in   []wire.NotifyEntry
		want []fs.Change
	}{
		{"none", nil, nil},
		{"created removed modified", []wire.NotifyEntry{e(added, "a"), e(removed, `d\b`), e(mod, "c")}, []fs.Change{
			{Kind: fs.ChangeCreated, Path: "a"},
			{Kind: fs.ChangeRemoved, Path: "d/b"},
			{Kind: fs.ChangeModified, Path: "c"},
		}},
		{"rename", []wire.NotifyEntry{e(oldName, `d\x`), e(newName, `e\y`)}, []fs.Change{
			{Kind: fs.ChangeRenamed, Path: "e/y", OldPath: "d/x"},
		}},
		{"rename between others", []wire.NotifyEntry{e(added, "a"), e(oldName, "x"), e(newName, "y"), e(mod, "a")}, []fs.Change{
			{Kind: fs.ChangeCreated, Path: "a"},
			{Kind: fs.ChangeRenamed, Path: "y", OldPath: "x"},
			{Kind: fs.ChangeModified, Path: "a"},
		}},
		{"two renames", []wire.NotifyEntry{e(oldName, "a"), e(newName, "b"), e(oldName, "c"), e(newName, "d")}, []fs.Change{
			{Kind: fs.ChangeRenamed, Path: "b", OldPath: "a"},
			{Kind: fs.ChangeRenamed, Path: "d", OldPath: "c"},
		}},
		{"old name moved out", []wire.NotifyEntry{e(oldName, "a")}, []fs.Change{{Kind: fs.ChangeRemoved, Path: "a"}}},
		{"old name then another change", []wire.NotifyEntry{e(oldName, "a"), e(mod, "b")}, []fs.Change{
			{Kind: fs.ChangeRemoved, Path: "a"},
			{Kind: fs.ChangeModified, Path: "b"},
		}},
		{"old name then old name", []wire.NotifyEntry{e(oldName, "a"), e(oldName, "b"), e(newName, "c")}, []fs.Change{
			{Kind: fs.ChangeRemoved, Path: "a"},
			{Kind: fs.ChangeRenamed, Path: "c", OldPath: "b"},
		}},
		{"new name moved in", []wire.NotifyEntry{e(newName, "a")}, []fs.Change{{Kind: fs.ChangeCreated, Path: "a"}}},
		{"bad old name", []wire.NotifyEntry{e(oldName, "../x"), e(newName, "y")}, []fs.Change{{Kind: fs.ChangeCreated, Path: "y"}}},
		{"bad new name", []wire.NotifyEntry{e(oldName, "x"), e(newName, `a:s`)}, []fs.Change{{Kind: fs.ChangeRemoved, Path: "x"}}},
		{"bad names skipped", []wire.NotifyEntry{e(added, `\abs`), e(added, ".."), e(removed, "ok"), e(mod, "a\x00")}, []fs.Change{
			{Kind: fs.ChangeRemoved, Path: "ok"},
		}},
		{"stream actions skipped", []wire.NotifyEntry{e(6, "a"), e(7, "a"), e(8, "a"), e(0, "a"), e(added, "b")}, []fs.Change{
			{Kind: fs.ChangeCreated, Path: "b"},
		}},
	}
	var c Client // a zero logger is disabled
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := c.changes(tt.in); !slices.Equal(got, tt.want) {
				t.Errorf("changes = %+v\nwant      %+v", got, tt.want)
			}
		})
	}
}
