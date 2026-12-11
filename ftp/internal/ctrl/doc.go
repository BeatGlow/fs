// Package ctrl implements the FTP control connection.
//
// It has the bounded reply reader of RFC 959 §4.2, the command writer, FEAT
// parsing (RFC 2389), and the sequence that takes a new connection to a
// logged-in one ready for transfers: greeting, TLS (implicit, or AUTH TLS of
// RFC 4217), HOST (RFC 7151), USER and PASS, OPTS UTF8 (RFC 2640), OPTS MLST
// (RFC 3659), TYPE I, PBSZ and PROT.
//
// A [Conn] runs one command at a time. Every exchange has a deadline from
// the caller's context and the call timeout, and a context that ends moves
// the deadline into the past, so nothing blocks past cancellation. After an
// I/O failure, a 421 reply or a cut transfer the connection is broken and
// must be closed. Arguments with CR, LF or NUL are refused before they reach
// the wire, so a file name can't smuggle in a second command.
package ctrl
