package nfs

import (
	"context"
	"fmt"
	"io/fs"
	"net/url"
	"strconv"
	"strings"
	"time"

	pfs "personal/fs"
)

func init() {
	pfs.Register("nfs", open)
}

// open implements the registry opener; see the package documentation for
// the URL form.
func open(ctx context.Context, u *url.URL) (pfs.FS, error) {
	return openURL(ctx, u, nil)
}

// openURL is open with an optional backend dialer that tests inject.
func openURL(ctx context.Context, u *url.URL, dial backendDialer) (pfs.FS, error) {
	host, port := u.Hostname(), u.Port()
	if host == "" {
		return nil, fmt.Errorf("nfs: URL %q has no host", u.Redacted())
	}
	if port == "" {
		port = DefaultPort
	}
	o := Options{dialBackend: dial}
	var explicit string
	q := u.Query()
	for key, vals := range q {
		val := vals[len(vals)-1]
		var err error
		switch key {
		case "vers":
			o.Versions = strings.Split(val, ",")
		case "uid":
			o.UID, err = parseUint32(val)
		case "gid":
			o.GID, err = parseUint32(val)
		case "timeout":
			o.CallTimeout, err = time.ParseDuration(val)
		case "maxopen":
			o.MaxOpenFiles, err = strconv.Atoi(val)
		case "maxinflight":
			o.MaxInFlight, err = strconv.Atoi(val)
		case "rsize":
			o.MaxReadSize, err = strconv.Atoi(val)
		case "readahead":
			o.ReadAhead, err = strconv.Atoi(val)
		case "export":
			explicit = val
		default:
			err = fmt.Errorf("unknown parameter")
		}
		if err != nil {
			return nil, fmt.Errorf("nfs: URL parameter %q: %w", key, err)
		}
	}
	addr := fmt.Sprintf("%s:%s", host, port)
	if strings.Contains(host, ":") {
		addr = fmt.Sprintf("[%s]:%s", host, port)
	}
	if explicit == "" {
		return Dial(ctx, addr, u.Path, &o)
	}
	f, err := Dial(ctx, addr, explicit, &o)
	if err != nil {
		return nil, err
	}
	dir := strings.Trim(u.Path, "/")
	if dir == "" {
		return f, nil
	}
	if !fs.ValidPath(dir) {
		_ = f.Close()
		return nil, fmt.Errorf("nfs: URL path %q is not a valid sub-directory: %w", u.Path, fs.ErrInvalid)
	}
	v, err := f.subFS(dir)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	// The view owns the connection: closing it closes the mount.
	v.sub = false
	return v, nil
}

func parseUint32(s string) (uint32, error) {
	v, err := strconv.ParseUint(s, 10, 32)
	return uint32(v), err
}
