// Package list implements parsers for FTP directory listings.
//
// It reads the machine-readable MLSD and MLST facts of RFC 3659 and, as a best
// effort, the LIST output of Unix and DOS/IIS servers, which no standard
// defines. All input is untrusted: the parsers never panic, bound what they
// keep, and skip lines they do not understand.
package list
