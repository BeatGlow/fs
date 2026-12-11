// Package netbios implements the NetBIOS name service backend of package
// discover.
//
// It sends NODE STATUS requests (RFC 1002 section 4.2.17) for the name "*" to
// the broadcast address of each IPv4 interface from an ephemeral UDP port, then
// asks each responder again by unicast before believing it. A host with an
// active unique <20> name (the file server service) is reported as an SMB
// server named after that name, in the workgroup named by its group <00> name.
//
// The backend only asks questions. It never registers, defends, queries
// or releases names, and it never answers anyone.
package netbios
