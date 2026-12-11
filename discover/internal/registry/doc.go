// Package registry defines the announcements that discovery backends report to
// package discover.
//
// Backends (mdns, ssdp, wsd, netbios) report what they see as Announcements,
// and the discover package merges them into servers.
package registry
