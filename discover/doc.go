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
package discover
