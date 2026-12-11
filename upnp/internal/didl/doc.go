// Package didl implements a DIDL-Lite decoder.
//
// DIDL-Lite is the XML format in which a ContentDirectory service returns
// objects, defined in ContentDirectory:4, clause 2.2 and Annex B.
//
// [Decode] is a streaming token loop: it hands each <container> and <item> to
// a callback as soon as the element ends, so memory stays flat however many
// objects a page holds. Only the properties a file system and a music
// indexer need get their own fields; other properties of known namespaces go
// to Extra, capped. Everything comes from the server and is untrusted:
// property strings are cut at 4 KiB, and the caller bounds the bytes.
package didl
