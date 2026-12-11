// Package pool implements a bounded pool of logged-in FTP control connections.
//
// FTP runs one command at a time per connection, so concurrency comes from
// holding several. Servers limit logins per address, so the bound is small and
// is lowered when the server refuses a login for that reason.
package pool
