// Package session implements one SMB connection.
//
// It covers the TCP transport, the reader goroutine, message ids and credits,
// signing and encryption, negotiation, session setup and tree connects. It also
// holds the allow-list of commands and access masks that keeps the client
// read-only, and later the keepalive and reconnect logic.
package session
