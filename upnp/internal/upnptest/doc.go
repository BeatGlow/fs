// Package upnptest implements a fake UPnP MediaServer for tests.
//
// It is an [net/http/httptest.Server] that serves a device description, a
// ContentDirectory control endpoint (Browse, GetSystemUpdateID,
// GetSortCapabilities) and the media bytes, from a tree of Nodes. Fields of
// [Server] switch on the server quirks the client must survive.
package upnptest
