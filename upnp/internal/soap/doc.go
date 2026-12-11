// Package soap implements the UPnP control client.
//
// It speaks SOAP 1.1 over HTTP as the UPnP Device Architecture 1.1 §3.2 uses
// it, with RPC-style bodies and UPnPError faults.
//
// A request is "POST <control URL>" with a SOAPACTION header naming the
// service type and action, and an envelope whose body holds one element per
// action with one child per in argument. The response body holds
// "<actionResponse>" with the out arguments, or a [Fault] whose detail carries
// a UPnPError with an error code. Responses are read with a token loop under
// a byte limit (the caller's) and an element limit (this package's).
package soap
