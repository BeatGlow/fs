// Package upnp implements a UPnP/DLNA media server client.
//
// It reads UPnP AV media servers, such as MiniDLNA, Jellyfin, Plex and most NAS
// boxes, as read-only file systems that implement the file system interfaces of
// [github.com/BeatGlow/fs].
//
// The root behaviour of every protocol is summarised in the README's Server
// roots section (https://github.com/BeatGlow/fs#server-roots).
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
// are dropped, invalid UTF-8 becomes U+FFFD and surrounding spaces are
// trimmed. An empty title, "." and ".." use the object ID instead, and a
// title that starts with "~id=" gets U+FF5E (～) for its "~", so it is never
// read as an ID component.
//
// Items get an extension from the resource URL (up to five letters or digits)
// or else from the MIME type, unless the title already ends with it. An audio
// item whose extension comes out as .mov, .qt, .mp4 or .m4v gets ".m4a"
// instead, because Jellyfin serves M4A as video/quicktime.
//
// Titles repeat within a container (two tracks named "Intro"), so names are
// made unique: entries are sorted by name and object ID, the first keeps the
// name, and the others get " (2)", " (3)" before the extension, skipping
// names already taken. A suffix can move when the server adds a sibling.
// Names are cut to 255 bytes on a rune boundary, keeping the suffix and the
// extension.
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
// bytes. [ItemOf] is a shortcut. Vendor properties are in Item.Extra; there is
// no disc number, because ContentDirectory defines none.
//
// # Album art
//
// Item.AlbumArtURI is the URL of an object's cover image, for an application
// that fetches images itself. [FS.OpenAlbumArt] fetches it through the file
// system instead, for an item or a container, under the same host policy,
// transport, timeouts and connection limits as a media read, so a hostile
// server cannot use the image URL to reach a host that media URLs may not. The
// image is read whole, at most 16 MiB, into a file with Stat, ReadAt and Seek.
// The FileInfo's Sys method returns an [*Item] whose MIME is the Content-Type
// the server sent. An object without art matches [io/fs.ErrNotExist], and a
// URL the host policy refuses matches [ErrHostPolicy].
//
// # Listing and caching
//
// A directory is listed with Browse, page by page, and the whole listing is
// kept: names depend on all siblings. Listings are cached for
// Options.ListingTTL and reused after that while GetSystemUpdateID returns
// the same value. [FS.SystemUpdateID] exposes that value for indexers. A zero
// ListingTTL means the default of 30 seconds, and a negative one disables the
// cache. One listing, all its pages together, may take at most
// Options.ListTimeout (default 5 minutes), so a server that never ends the list
// cannot keep a call busy; the call then fails with an error matching
// [context.DeadlineExceeded]. A listing may also need at most
// Options.MaxListingSize bytes of estimated memory (default 64 MiB, about
// 100000 typical music items), on top of the MaxChildren count; over it, the
// call fails with an error matching [ErrLimit]. The cache holds at most twice
// that much, and keeps only the chosen resource of each item.
// Browse asks for the properties the package uses; if the server
// rejects that list with fault 402, 501, 600, 601 or 720, the client retries
// once with "*" and keeps using it (Options.FilterAll starts there).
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
// A regular file holds one of the Options.MaxOpenFiles slots (default 64)
// from Open until Close, and so does a file from [FS.OpenAlbumArt]. Open
// waits for a free slot until its context ends; closing the file system
// wakes the waiters with an error matching [io/fs.ErrClosed]. A directory
// holds no slot.
//
// # Server quirks
//
// The client copes with servers that:
//
//   - report TotalMatches as 0 (unknown): it pages until an empty page;
//   - ignore RequestedCount: it advances by the objects decoded, and a page
//     that repeats the previous one fails with an error instead of looping;
//   - answer a fault with HTTP 200, or answer 200 with an empty envelope,
//     which is an error;
//   - put HTML entities or a stray "&" in the DIDL-Lite: the document is
//     parsed again leniently when a strict parse fails before the first object;
//   - give no res@size: Stat and Open send a HEAD request, or a one-byte ranged
//     GET when the server rejects HEAD;
//   - send no Content-Length (live streams): the size is unknown;
//   - ignore Range or send a Content-Range that does not match: see Reading;
//   - serve the resource from another host: see Security.
//
// No DLNA request headers (transferMode.dlna.org) are sent.
//
// # Watching
//
// [FS.Watch] implements [github.com/BeatGlow/fs.Watcher] by polling
// [FS.SystemUpdateID] every Options.WatchInterval (default 30s). UPnP cannot
// say what changed, so a new value gives one [github.com/BeatGlow/fs.ChangeRescan] for the watched
// directory, and the caller lists it again. The watch is for the whole content
// directory, wherever dir is, and some servers bump the ID for changes that do
// not affect what they list.
//
// # Security
//
// Everything the server sends is untrusted. XML is parsed with token loops
// under byte, depth and count limits (see [Options]). Control, resource and
// album art URLs must use http or https and point at the description's host
// (any port) unless Options.AllowCrossHost is set; others fail with
// [ErrHostPolicy]. That includes a control URL that is absolute or that
// the description's URLBase moves to another host: [Dial] fails. Redirects
// follow the same rule, and a refused one matches [ErrHostPolicy] too. A
// link-local IPv6 address is the same host only with the same zone:
// fe80::1%en0 and fe80::1%en1, or fe80::1 without a zone, are different
// hosts.
// [FS.OpenAlbumArt] applies the rule when it opens the art.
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
// a bare UDN (upnp://<uuid>/) is refused with an error matching
// [errors.ErrUnsupported] and a hint; use package discover, whose upnp results
// open with this package.
//
// # State
//
// With [github.com/BeatGlow/fs.WithStateFunc] the function hears the state of
// the server as the last request saw it. This package keeps no connection, so
// there is no reconnecting state. Opening reports connecting, then connected
// (or the state the failure implies, then closed). After that every request
// reports its final outcome once, retries and redirects included: any HTTP
// answer is connected, except a 401 that authentication could not resolve
// (auth-required); an untrusted certificate is trust-required; a failure to
// reach the server, a timeout and a body cut off for good are unreachable.
// A request the caller cancelled reports nothing. [FS.Ping] fetches the device description. Close reports closed
// once.
//
// # Options and logging
//
// Every [Options] field has a With function. [Dial] and
// [github.com/BeatGlow/fs.Open] accept them next to
// [github.com/BeatGlow/fs.WithLogger], which this package does not duplicate.
// Without [github.com/BeatGlow/fs.WithLogger] nothing is logged; with it, the
// package logs protocol events at Debug and the AllowCrossHost setting at Warn.
package upnp
