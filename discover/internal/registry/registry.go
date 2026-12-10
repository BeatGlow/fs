// Package registry is the contract between discovery backends (mdns, ssdp,
// wsd, netbios) and the discover package: backends report what they see as
// Announcements; the discover package merges them into servers.
package registry

import (
	"context"
	"net/netip"
	"time"
)

// Source names a discovery backend.
type Source string

// Discovery sources.
const (
	MDNS    Source = "mdns"
	SSDP    Source = "ssdp"
	WSD     Source = "wsd"
	NetBIOS Source = "netbios"
)

// Announcement is one observation of one service by one backend. Every field
// comes from untrusted network input and has already been length-limited by
// the backend.
type Announcement struct {
	// Source is the backend that saw it.
	Source Source

	// Kind is the file system kind the service maps to: "smb", "nfs",
	// "webdav", "webdavs", "sftp", "ftp", "upnp". Backends report only kinds
	// they can turn into a URL.
	Kind string

	// ID identifies the service within Source and stays stable across
	// refreshes: DNS-SD instance+type+domain, UPnP UDN, WSD endpoint
	// address, or NetBIOS name+address.
	ID string

	// Name is the human-readable name to show (instance label,
	// friendlyName, computer name).
	Name string

	// Host is a host name for the URL (SRV target, NetBIOS name), or "" to
	// use the first address.
	Host string

	// Addrs are the service's addresses with port, most preferred first.
	Addrs []netip.AddrPort

	// Path is the path part for the URL (NFS export, WebDAV root, UPnP
	// description path), or "".
	Path string

	// User is a user name hint for the URL's user part (DNS-SD TXT "u"), or "".
	User string

	// Domain is the NetBIOS workgroup or Windows domain, or "".
	Domain string

	// Model is a device model, if advertised.
	Model string

	// Attrs holds other key/value data worth showing (TXT records, UPnP
	// manufacturer), keys lower-cased.
	Attrs map[string]string

	// Iface is the network interface the announcement arrived on.
	Iface string

	// Expires is when the observation lapses without a refresh. The zero
	// time means it never expires on its own.
	Expires time.Time

	// Gone reports a goodbye (mDNS TTL 0, ssdp:byebye, WSD Bye): the
	// service with this Source and ID left.
	Gone bool
}

// Backend is implemented by each discovery source.
type Backend interface {
	// Source names the backend.
	Source() Source

	// Run browses until ctx is done, sending observations to emit. emit
	// must not be called after Run returns. Run returns nil when ctx is
	// done, or an error when the backend cannot run at all (for example
	// no usable interface); transient network errors are logged and
	// retried inside Run.
	Run(ctx context.Context, emit func(Announcement)) error
}
