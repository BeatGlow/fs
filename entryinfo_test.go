package fs

import (
	"context"
	"testing"
)

// infoCalls records how a test entry was asked for its info.
type infoCalls struct {
	info    int             // calls to Info
	infoCtx int             // calls to InfoContext
	ctx     context.Context // ctx of the last InfoContext call
}

// plainEntry is a DirEntry that counts its Info calls.
type plainEntry struct {
	DirEntry
	calls *infoCalls
}

func (e plainEntry) Info() (FileInfo, error) {
	e.calls.info++
	return e.DirEntry.Info()
}

// ctxEntry is a plainEntry with an InfoContext method.
type ctxEntry struct {
	plainEntry
}

func (e ctxEntry) InfoContext(ctx context.Context) (FileInfo, error) {
	e.calls.infoCtx++
	e.calls.ctx = ctx
	return e.DirEntry.Info()
}

func TestEntryInfoContext(t *testing.T) {
	t.Parallel()
	ents, err := ReadDir(NewMemory(map[string][]byte{"a.txt": []byte("alpha")}), ".")
	if err != nil || len(ents) != 1 {
		t.Fatalf("ReadDir = %v, %v", ents, err)
	}
	valued := context.WithValue(context.Background(), walkCtxKey{}, "caller")
	tests := []struct {
		name      string
		ctx       context.Context
		ctxMethod bool // the entry has an InfoContext method
		want      infoCalls
		canceled  bool
	}{
		{name: "plain entry", ctx: valued, want: infoCalls{info: 1}},
		{name: "plain entry, nil ctx", ctx: nil, want: infoCalls{info: 1}},
		{name: "plain entry, canceled", ctx: canceled(), canceled: true},
		{name: "InfoContext entry", ctx: valued, ctxMethod: true, want: infoCalls{infoCtx: 1, ctx: valued}},
		{name: "InfoContext entry, nil ctx", ctx: nil, ctxMethod: true, want: infoCalls{infoCtx: 1}},
		{name: "InfoContext entry, canceled", ctx: canceled(), ctxMethod: true, canceled: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var calls infoCalls
			var d DirEntry = plainEntry{ents[0], &calls}
			if tt.ctxMethod {
				d = ctxEntry{plainEntry{ents[0], &calls}}
			}
			fi, err := EntryInfoContext(tt.ctx, d)
			if calls != tt.want {
				t.Errorf("entry calls = %+v; want %+v", calls, tt.want)
			}
			if tt.canceled {
				wantCanceled(t, "EntryInfoContext", err)
				return
			}
			if err != nil || fi.Name() != "a.txt" || fi.Size() != 5 {
				t.Errorf("EntryInfoContext = %v, %v; want a.txt of 5 bytes", fi, err)
			}
		})
	}
}
