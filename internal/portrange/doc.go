// Package portrange implements user-configured ranges of local ports.
//
// It binds listeners inside them. Protocols that must accept a connection from
// a server, such as FTP in active mode, take their ports from here so that a
// firewall can be opened for a known range.
package portrange
