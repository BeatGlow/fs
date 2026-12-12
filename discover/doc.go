// Package discover implements discovery of file servers on the local network.
//
// It presents the servers it finds as file systems.
//
// [Open] starts a live browser and returns a neighbourhood [FS] whose root
// lists one directory per discovered service, named "<name> (<kind>)". A path
// below such a directory is served by that server, which connects on first use
// through [github.com/BeatGlow/fs.Open] with the options given to [Open].
// [Servers] and [Scan] give the same servers as [Server] values without the
// directory layer.
//
// Discovery is read-only. It sends queries and listens; it never answers
// queries, registers names or opens listening TCP ports. Everything it hears is
// untrusted network input: it only shapes the URL and display name of a server
// and never becomes a credential or a trust decision. Servers open without
// credentials unless [WithDiscoveredCredentials] is given. A server's URL is
// fixed by the first announcement that created it; later announcements, from
// any machine, cannot redirect it.
//
// By default discovery uses the interfaces that are up, multicast-capable
// (broadcast-capable for NetBIOS) and not loopback, and skips those that look
// virtual: point-to-point links, VPN tunnels, and container and VM bridges.
// Queries then stay off a VPN and don't find containers. The judgement rests on
// interface names and flags, so it is a heuristic. [WithVirtualInterfaces]
// includes them, and [WithInterfaces] always uses the interfaces it names.
// On Windows every adapter whose name contains "vEthernet" counts as virtual.
// A host whose LAN goes through a Hyper-V external switch reaches it through
// such an adapter, so it needs one of those two options to find anything.
//
// On Windows the package builds, but binding a UDP port that other programs
// share (SO_REUSEPORT) is refused. The mDNS, SSDP and WS-Discovery backends
// then cannot listen for announcements on their well-known ports, and rely on
// queries sent from an ephemeral port.
//
// Servers of a kind that no package has registered with [fs.Register] are
// listed, report Supported false, and fail every file operation with an error
// wrapping [errors.ErrUnsupported].
//
// # Events
//
// [Events] reports each server that appears, changes or leaves. A server
// leaves in one of two ways: its source says goodbye, or the time to live of
// everything that announced it runs out. Each announcement carries a lifetime
// (a source that has none gets a fixed one), which is clamped to
// [WithTTLLimits], default 0 to 2h, and renewed whenever the source hears the
// server again. A server with observations from several sources leaves when
// the last of them does; until then the others keep it, and an update event
// reports the change in [ServerInfo.Sources]. The table drops an observation at
// the instant its lifetime ends, so the delay after the last sign of life is
// that lifetime, not a polling interval.
//
//   - mDNS: a record with TTL 0 is a goodbye. The backend keeps it for one
//     second (RFC 6762 section 10.1) and then reports the server gone, so the
//     removal comes about one second after the packet. Without a goodbye the
//     server lives for the shorter of its PTR and SRV TTL, capped at 2h
//     before [WithTTLLimits]. The backend asks again at 80, 85, 90 and 95
//     percent of the TTL, so a server that is still there stays.
//   - SSDP: ssdp:byebye removes the server at once. Otherwise the CACHE-CONTROL
//     max-age applies, 30 minutes if absent, held within 1 second to 24 hours.
//   - WS-Discovery: Bye removes the server at once, but only when sent from the
//     host that announced it. The protocol carries no lifetime, so each
//     sighting lives 10 minutes. A probe round runs every
//     [WithScanInterval], default 30s, and renews it.
//   - NetBIOS: there is no goodbye. Each answer lives 10 minutes, renewed by
//     the probe round every [WithScanInterval]. A host that answers under a
//     new name reports the old one gone at once.
//
// Whatever the source, [WithTTLLimits] has the last word: MaxTTL (default 2h)
// shortens any lifetime above it, and MinTTL lengthens any below it, goodbyes
// excepted. A backend that cannot bind its listening port (see the note on
// Windows above) never hears goodbyes, so its servers leave by lifetime
// alone. A removed [Server] stays usable until [Server.Close].
package discover
