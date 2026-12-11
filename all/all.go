// Package all registers every file system kind this module supports. Import
// it for its side effect to let [github.com/BeatGlow/fs.Open] open any supported URL:
//
//	import (
//		"github.com/BeatGlow/fs"
//		_ "github.com/BeatGlow/fs/all"
//	)
//
// It registers ftp, ftps, http, https, nfs, sftp, smb, upnp, webdav and
// webdavs, next to the file and memory kinds that package fs registers
// itself. Programs that need only a few kinds should import those packages
// instead and keep the rest out of the binary.
//
// Package all does not import [github.com/BeatGlow/fs/discover], which finds
// servers rather than opening a URL.
package all

import (
	_ "github.com/BeatGlow/fs/ftp"    // ftp, ftps
	_ "github.com/BeatGlow/fs/http"   // http, https
	_ "github.com/BeatGlow/fs/nfs"    // nfs
	_ "github.com/BeatGlow/fs/sftp"   // sftp
	_ "github.com/BeatGlow/fs/smb"    // smb
	_ "github.com/BeatGlow/fs/upnp"   // upnp
	_ "github.com/BeatGlow/fs/webdav" // webdav, webdavs
)
