// Package idxtest implements a fake autoindex web server for tests.
//
// It serves an [io/fs.FS] the way nginx, Apache and lighttpd do: directories
// without a trailing slash redirect to one with it, a directory URL answers
// with a listing in the chosen flavor, and files come with ETag, Last-Modified
// and Range support. Fault injection hooks let tests break any of that.
package idxtest
