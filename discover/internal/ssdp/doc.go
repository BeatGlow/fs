// Package ssdp implements the Simple Service Discovery Protocol backend of
// package discover.
//
// It sends M-SEARCH requests from ephemeral ports, optionally listens for
// NOTIFY announcements, fetches the device description from the announcing host
// and reports UPnP media servers as registry announcements.
//
// Everything received is untrusted. The package never answers searches and
// never publishes anything, and it fetches a LOCATION only when the URL's
// host is the address the packet came from.
package ssdp
