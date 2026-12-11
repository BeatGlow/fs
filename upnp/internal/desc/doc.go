// Package desc implements a parser for UPnP device descriptions.
//
// A description is the XML document a device serves at its LOCATION URL; it
// names the device and lists its services with their control and event URLs
// (UPnP Device Architecture 1.1, §2.3).
//
// The parser is a token loop with limits (package xmlx); it never unmarshals
// into reflective structs. Relative URLs are resolved against URLBase when the
// document has one (UPnP 1.0) and otherwise against the URL the description
// was fetched from (DA 1.1 §2.3, RFC 3986 §5).
package desc
