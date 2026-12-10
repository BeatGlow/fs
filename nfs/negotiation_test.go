package nfs_test

import (
	"bytes"
	"testing"
	"testing/fstest"

	"github.com/BeatGlow/fs/nfs"
	"github.com/BeatGlow/fs/nfs/internal/nfstest"
)

func TestDialNegotiatesHighestServerVersion(t *testing.T) {
	t.Parallel()
	sparse := append(append([]byte("head"), make([]byte, 4000)...), []byte("tail")...)
	root := fstest.MapFS{"hello.txt": {Data: []byte("hello, world\n")}, "sparse.bin": {Data: sparse}}
	tests := []struct {
		name     string
		minors   []uint32
		versions []string // Options.Versions; nil means the default
		want     string
		wantErr  bool
	}{
		{name: "default, 4.2 server", minors: []uint32{0, 1, 2}, want: "4.2"},
		{name: "default, 4.1 server", minors: []uint32{0, 1}, want: "4.1"},
		{name: "default, 4.0 server", minors: []uint32{0}, want: "4.0"},
		{name: "default, session-only server", minors: []uint32{1, 2}, want: "4.2"},
		{name: "order is the caller's", minors: []uint32{0, 1, 2}, versions: []string{"4.0", "4.2"}, want: "4.0"},
		{name: "explicit 4.1", minors: []uint32{0, 1, 2}, versions: []string{"4.1"}, want: "4.1"},
		{name: "explicit 4.2 on a 4.1 server falls back", minors: []uint32{0, 1}, versions: []string{"4.2", "4.1"}, want: "4.1"},
		{name: "nothing in common", minors: []uint32{0}, versions: []string{"4.2", "4.1"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv := nfstest.NewServer(t, root, &nfstest.Options{MinorVersions: tt.minors, MaxRead: 1 << 20})
			fsys, err := nfs.Dial(t.Context(), "nfs://"+srv.Addr()+"/export", nfs.WithVersions(tt.versions...))
			if tt.wantErr {
				if err == nil {
					_ = fsys.Close()
					t.Fatal("Dial succeeded")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer fsys.Close() //nolint:errcheck // test
			if fsys.Version() != tt.want {
				t.Errorf("Version() = %q, want %q", fsys.Version(), tt.want)
			}
			for name, want := range map[string][]byte{"hello.txt": []byte("hello, world\n"), "sparse.bin": sparse} {
				got, err := fsys.ReadFile(name)
				if err != nil || !bytes.Equal(got, want) {
					t.Errorf("ReadFile(%q) = %d bytes, %v, want %d", name, len(got), err, len(want))
				}
			}
		})
	}
}

func TestCloseDestroysSession(t *testing.T) {
	t.Parallel()
	for _, v := range []string{"4.1", "4.2"} {
		t.Run(v, func(t *testing.T) {
			t.Parallel()
			srv := nfstest.NewServer(t, fstest.MapFS{"a": {Data: []byte("a")}}, nil)
			fsys, err := nfs.Dial(t.Context(), "nfs://"+srv.Addr()+"/export", nfs.WithVersions(v))
			if err != nil {
				t.Fatal(err)
			}
			if st := srv.Stats(); st.Clients != 1 || st.Sessions != 1 {
				t.Fatalf("server holds %d clients, %d sessions after Dial", st.Clients, st.Sessions)
			}
			if err := fsys.Close(); err != nil {
				t.Fatal(err)
			}
			if st := srv.Stats(); st.Clients != 0 || st.Sessions != 0 {
				t.Errorf("server holds %d clients, %d sessions after Close", st.Clients, st.Sessions)
			}
		})
	}
}

func TestManyFSInstancesGetDistinctClients(t *testing.T) {
	t.Parallel()
	srv := nfstest.NewServer(t, fstest.MapFS{"a": {Data: []byte("a")}}, nil)
	for i := range 3 {
		fsys, err := nfs.Dial(t.Context(), "nfs://"+srv.Addr()+"/export", nfs.WithVersions("4.1"))
		if err != nil {
			t.Fatal(err)
		}
		defer fsys.Close() //nolint:errcheck // test
		if got := srv.Stats().Clients; got != i+1 {
			t.Fatalf("after %d Dials the server holds %d clients, want %d: owners must not collide", i+1, got, i+1)
		}
	}
}
