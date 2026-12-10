// Package netx holds the socket and rate-limiting code that the discovery
// backends (mdns, ssdp, wsd, netbios) share: a per-source packet limiter,
// interface selection, multicast send and listen sockets, and binding a UDP
// port that other programs on the host also use.
package netx
