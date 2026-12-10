// Package dcerpc implements the parts of connection-oriented DCE/RPC
// (C706 as extended by MS-RPCE) that a client needs to call one interface
// over a byte stream: bind, request and response PDUs, fragmentation, and
// NDR encoding of the types the calls use. The SMB client uses it to list
// shares through the srvsvc named pipe.
//
// The package is part of the clean-room SMB client: see the SMB paragraph
// in AGENTS.md for the references it may be written from.
package dcerpc
