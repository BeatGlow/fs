// Package index implements parsers for the directory listings that web servers
// produce.
//
// No standard defines a listing, so the parsers are best-effort. [ParseJSON]
// reads nginx "autoindex_format json" (and lighttpd "?json", repaired),
// [ParseXML] reads nginx "autoindex_format xml", and [ParseHTML] reads Apache
// mod_autoindex, nginx HTML, lighttpd mod_dirlisting and, as a fallback, any
// page whose links point at children of the directory.
//
// All parsers read tokens, never unmarshal into structs, and stop at the
// limits in [Limits]. Names that are unsafe as a single path element are
// dropped, as are duplicates.
package index
