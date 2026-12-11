// Package mdns implements the multicast DNS service discovery backend of
// package discover.
//
// It sends multicast DNS queries (RFC 6762) for the file service types of RFC
// 6763, resolves PTR, SRV, TXT, A and AAAA records into [registry.Announcement]
// values and keeps a TTL cache so that expiry and goodbyes become announcements
// with Gone set.
//
// The backend never answers queries and never publishes records. It starts
// with one-shot queries from an ephemeral port (RFC 6762 sections 5.1 and
// 6.7), which works beside the system responder, and repeats them with
// backoff. With Config.Continuous it also binds port 5353 with address reuse
// to see announcements and goodbyes; when binding fails it keeps the
// periodic one-shot queries. Everything received is untrusted: packets are
// size-limited and rate-limited per source, checked for on-link source and
// TTL 255, and every collection is bounded. Host addresses outside the
// interface's subnets are kept only when private (RFC 1918, RFC 4193),
// which is what an mDNS reflector between VLANs hands out.
package mdns
