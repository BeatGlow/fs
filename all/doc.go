// Package all registers every file system kind of this module.
//
// Import it for its side effect to let [github.com/BeatGlow/fs.Open] open any
// supported URL:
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
