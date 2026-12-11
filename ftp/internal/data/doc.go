// Package data implements FTP data connections and the transfers that run on
// them.
//
// Passive mode asks with EPSV (RFC 2428) and falls back to PASV, whose
// reply is parsed leniently (RFC 1123 §4.1.2.6). The data host is the
// control connection's peer: an EPSV reply carries only a port, and a PASV
// address that differs is replaced (servers behind NAT report their
// private address) or refused, so a server can't point the client at a
// third host (RFC 2577 §3). Active mode, used only when asked for, listens
// on a configured port range, announces the address with PORT or EPRT, and
// accepts only a connection from the control peer.
//
// Under PROT P the data connection runs TLS with the control connection's
// configuration and session cache, so that it resumes the control session
// as servers such as vsftpd require. A transfer is complete only when the
// data ends and the final reply is positive; a transfer cut short is
// aborted with ABOR, and a server that does not settle leaves the control
// connection marked broken.
package data
