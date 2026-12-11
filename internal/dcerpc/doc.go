// Package dcerpc implements a connection-oriented DCE/RPC client.
//
// It covers the parts of C706, as extended by MS-RPCE, that a client needs to
// call one interface over a byte stream: bind, request and response PDUs,
// fragmentation, and NDR encoding of the types the calls use. The SMB client
// uses it to list shares through the srvsvc named pipe.
//
// The package is part of the clean-room SMB client: see the SMB paragraph
// in AGENTS.md for the references it may be written from.
package dcerpc
