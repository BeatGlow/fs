// Package wire implements a codec for the SSH File Transfer Protocol.
//
// It is hand-written, covers version 3 (draft-ietf-secsh-filexfer-02), and is
// limited to what a read-only client and a test server need.
//
// Framing is a uint32 length (counting the type byte and the payload), a type
// byte and the payload. Integers are big-endian; a string is a uint32 length
// followed by that many bytes. [Encoder] appends to a byte slice and [Decoder]
// reads from one, with a sticky error, so a decode function reads every field
// and checks [Decoder.Err] once. Neither uses reflection.
//
// # Untrusted input
//
// Every length and count read from the wire is checked against the bytes that
// remain and against a [Limits] value before anything is allocated:
// [ReadFrame] refuses a frame longer than [Limits.MaxPacket] without reading
// its body, a string longer than [Limits.MaxString] is an error, and counts
// of names and extension pairs are bounded by both [Limits] and the bytes
// left. Decoded byte slices are copies, so they stay valid after the frame
// buffer is reused.
//
// # Messages
//
// Each packet type is a struct implementing [Message]. [Marshal] frames a
// message and [Unmarshal] turns a type byte and payload into a message.
// [Unmarshal] returns [ErrUnknownType] for types it does not implement (the
// write operations among them) and [PeekID] lets a server answer such a
// request with SSH_FX_OP_UNSUPPORTED.
package wire
