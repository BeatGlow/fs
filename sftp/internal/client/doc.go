// Package client implements a request/response multiplexer for the SFTP
// subsystem.
//
// It speaks version 3 over an [io.ReadWriteCloser] that carries the subsystem's
// byte stream (an SSH channel, or one end of a [net.Pipe] in tests).
//
// # Concurrency
//
// A [Client] is safe for concurrent use. Any number of goroutines may issue
// requests at once, up to [Config.MaxInFlight]; further callers block until
// a slot frees up or their context ends. Requests are written one at a time,
// replies may arrive in any order. One reader goroutine, started by [New],
// reads every packet and hands it to the call waiting on its request ID.
//
// # Cancellation
//
// SFTP has no way to cancel a request. When a call's context ends, the call
// returns ctx.Err() at once and its request ID is marked abandoned; the
// reply, when it comes, is dropped. The abandoned request keeps its in-flight
// slot until the reply arrives, because the server is still working on it,
// so a server that never answers eventually fills the slots and makes new
// calls wait for their own contexts. A blocked write cannot be interrupted by a
// context; only [Client.Close] or a failed connection unblocks it.
//
// # Ownership and failure
//
// [New] takes ownership of the connection and starts the reader goroutine;
// [Client.Close] closes the connection and waits for the goroutine to exit.
// Anything that leaves the byte stream in an unknown state makes the whole
// client unusable: a read or write error, a frame over [Config.MaxPacket], a
// packet that does not decode, a reply for an ID nobody waits for or an
// unexpected packet type. The client then closes the connection, fails every
// pending call with the cause, closes the channel returned by [Client.Done]
// and reports the cause from [Client.Err]. A dead client never recovers; the
// caller makes a new one on a new connection.
//
// A STATUS reply that reports a failure of one operation (no such file,
// permission denied) is not a connection failure. It is returned as a
// [*StatusError] and the client stays usable.
//
// # Read-only
//
// The client has no operation that modifies the server. It sends only INIT,
// OPEN with the READ flag, CLOSE, READ, LSTAT, FSTAT, STAT, OPENDIR, READDIR,
// REALPATH, READLINK and EXTENDED for limits@openssh.com.
package client
