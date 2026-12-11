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
