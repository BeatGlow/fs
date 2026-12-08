// Package session manages the client ID and session of an NFSv4.1 or 4.2
// connection and sends compounds through it.
//
// [Create] runs EXCHANGE_ID, CREATE_SESSION and RECLAIM_COMPLETE. After
// that, [Session.Do] prepends SEQUENCE to every compound, using a slot of
// the session's [Sequencer], and removes the SEQUENCE result from the
// reply so that callers index results as if the compound had no SEQUENCE.
//
// # Slots
//
// The fore channel has at most Config.MaxSlots slots, fewer if the server
// grants fewer. A request holds one slot until its reply arrives. The
// sequence ID of a slot advances when the server executed SEQUENCE and
// stays when SEQUENCE failed. When a request gets no reply, the slot is
// marked uncertain and the next request on it first sends a SEQUENCE-only
// probe with the unanswered sequence ID, which settles whether the server
// consumed it.
//
// # Errors
//
// NFS4ERR_DELAY from SEQUENCE retries the same slot and sequence ID until
// Config.RetryTimeout runs out. NFS4ERR_SEQ_MISORDERED and
// NFS4ERR_SEQ_FALSE_RETRY retire the slot; NFS4ERR_BADSLOT shrinks the
// table. NFS4ERR_BADSESSION, NFS4ERR_DEADSESSION and
// NFS4ERR_CONN_NOT_BOUND_TO_SESSION create a new session (and a new client
// ID when the server forgot the old one) and repeat the request.
//
// # Lease
//
// Once [Session.SetLease] is called, a goroutine owned by the session sends
// a SEQUENCE-only compound whenever the session has been idle for a third
// of the lease. [Session.Close] stops it, then sends DESTROY_SESSION and
// DESTROY_CLIENTID.
//
// # Hooks
//
// [Hooks] lets a higher layer react to events that invalidate state it
// holds, such as open stateids. This package holds no such state itself.
package session
