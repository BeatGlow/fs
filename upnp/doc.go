// Package upnp implements a UPnP/DLNA media server client.
//
// It reads UPnP AV media servers, such as MiniDLNA, Jellyfin, Plex and most NAS
// boxes, as read-only file systems that implement the file system interfaces of
// [github.com/BeatGlow/fs].
//
// [Dial] fetches the device description, finds the ContentDirectory service
// and returns an [*FS] over it. The package registers the kind "upnp", so
// after importing it
//
//	fs.Open(ctx, "upnp://192.168.1.10:8200/Music?desc=/rootDesc.xml")
//
// works. Only the read-only actions Browse, GetSystemUpdateID and
// GetSortCapabilities are called, and media is read with GET and HEAD.
//
// # Mapping
//
// Containers are directories and items are regular files. An item's bytes
// come from one of its resources: an http-get resource that is not a
// playlist, preferring a MIME type that fits the item class, then one that is
// not marked as transcoded (DLNA.ORG_CI=1), then the largest, then the first.
//
// Entry names come from dc:title. "/" becomes U+2215 (∕), control characters
// are dropped, invalid UTF-8 becomes U+FFFD, and names are cut to 255 bytes.
// An empty title uses the object ID. Items get an extension from the
// resource URL or MIME type unless the title already ends with it; audio
// items labelled as MP4 or QuickTime video get ".m4a". Titles
// repeat within a container (two tracks named "Intro"), so names are made
// unique: the entry with the lowest object ID keeps the name, the others get
// " (2)", " (3)" before the extension. A suffix can move when the server
// adds a sibling.
//
// Titles and suffixes are not stable keys. [io/fs.FileInfo] values implement
// [github.com/BeatGlow/fs.IdentityInfo]: FileID is "<device UDN>/<object ID>",
// and the path component "~id=<object ID, URL-escaped>" opens an object by ID
// without resolving titles, for example "~id=64%241%242/~id=64%241%242%243".
// Object IDs survive renames but not every server keeps them across rescans; a
// server reports a missing ID as error 701, which matches [io/fs.ErrNotExist].
//
// # Metadata
//
// The Sys method of every FileInfo returns an [*Item] with the
// ContentDirectory metadata (artist, album, track number, duration, sample
// rate and more), so an indexer can show a library before reading any
// bytes. [ItemOf] is a shortcut.
//
// # Listing and caching
//
// A directory is listed with Browse, page by page, and the whole listing is
// kept: names depend on all siblings. Listings are cached for
// Options.ListingTTL and reused after that while GetSystemUpdateID returns
// the same value. [FS.SystemUpdateID] exposes that value for indexers.
//
// # Reading
//
// Sequential reads share one GET response, which also works on servers that
// ignore Range. Seeks and ReadAt use ranged GETs and check Content-Range. A
// server that ignores Range is read past at most 1 MiB; beyond that ReadAt
// fails with an error matching [errors.ErrUnsupported]. Items with no size
// in the listing get one HEAD request on Stat and Open; live streams have no
// size, report 0 and can only be read sequentially.
//
// # Security
//
// Everything the server sends is untrusted. XML is parsed with token loops
// under byte, depth and count limits (see [Options]). Control, resource and
// album art URLs must use http or https and point at the description's host
// (any port) unless Options.AllowCrossHost is set; others fail with
// [ErrHostPolicy].
//
// # URLs
//
// The registered opener accepts
//
//	upnp://host[:port]/[container path]?desc=/rootDesc.xml&root=0
//
// Each [Options] field with a url tag has a query parameter of that name.
// Unknown and repeated parameters are errors. Without desc a few common
// description paths are tried. A UPnP server has no password. A host that is
// a bare UDN is not resolved here; use package discover, whose upnp results
// open with this package.
//
// # Options and logging
//
// Every [Options] field has a With function. [Dial] and
// [github.com/BeatGlow/fs.Open] accept them next to
// [github.com/BeatGlow/fs.WithLogger], which this package does not duplicate.
// Without [github.com/BeatGlow/fs.WithLogger] nothing is logged; with it, the
// package logs protocol events at Debug and the AllowCrossHost setting at Warn.
package upnp
