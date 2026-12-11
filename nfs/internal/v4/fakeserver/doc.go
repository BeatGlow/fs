// Package fakeserver implements a minimal in-memory NFS RPC endpoint for tests.
//
// The NFS client packages use it in their unit tests. It speaks NFSv4, answers
// NULL and hands every COMPOUND to a test-supplied function; it holds no file
// system of its own.
package fakeserver
