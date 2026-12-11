// Package xmlx implements the guarded XML token reader that the UPnP decoders
// share.
//
// Device descriptions, SOAP envelopes and DIDL-Lite documents all come from
// the server and are untrusted. A [Reader] wraps [encoding/xml]'s token decoder
// and enforces limits on nesting depth and token count as it goes, refuses
// DOCTYPE declarations with an internal subset, and accepts the two
// encodings UPnP servers declare: UTF-8 and, from a few old servers,
// ISO-8859-1. The byte budget is the caller's: wrap the source in a limited
// reader first.
package xmlx
