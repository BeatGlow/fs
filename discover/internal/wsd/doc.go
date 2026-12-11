// Package wsd implements the WS-Discovery backend of package discover.
//
// It sends Probe messages from ephemeral ports, optionally listens for Hello
// and Bye announcements on port 3702, and reports Windows computers (the
// pub:Computer type) as SMB servers. The computer name and workgroup or domain
// come from a WS-Transfer Get of the device metadata, sent only to the host
// that announced itself.
//
// Everything received is untrusted. The package never answers probes and
// never announces anything.
package wsd
