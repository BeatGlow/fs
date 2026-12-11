// Package netx provides the networking code that the discovery backends share.
//
// The backends are mdns, ssdp, wsd and netbios, and the shared code is a
// per-source packet limiter, interface selection, multicast send and listen
// sockets, and binding a UDP port that other programs on the host also use.
package netx
