package wire

import "fmt"

// Status is an NTSTATUS value (MS-ERREF section 2.3).
type Status uint32

// NTSTATUS values the client handles, from MS-ERREF section 2.3.1. The
// table grows with the operations the client implements.
const (
	StatusSuccess                Status = 0x00000000
	StatusPending                Status = 0x00000103
	StatusInvalidParameter       Status = 0xC000000D
	StatusMoreProcessingRequired Status = 0xC0000016
	StatusAccessDenied           Status = 0xC0000022
	StatusLogonFailure           Status = 0xC000006D
	StatusNotSupported           Status = 0xC00000BB
	StatusNetworkNameDeleted     Status = 0xC00000C9
	StatusUserSessionDeleted     Status = 0xC0000203
)

var statusNames = map[Status]string{
	StatusSuccess:                "STATUS_SUCCESS",
	StatusPending:                "STATUS_PENDING",
	StatusInvalidParameter:       "STATUS_INVALID_PARAMETER",
	StatusMoreProcessingRequired: "STATUS_MORE_PROCESSING_REQUIRED",
	StatusAccessDenied:           "STATUS_ACCESS_DENIED",
	StatusLogonFailure:           "STATUS_LOGON_FAILURE",
	StatusNotSupported:           "STATUS_NOT_SUPPORTED",
	StatusNetworkNameDeleted:     "STATUS_NETWORK_NAME_DELETED",
	StatusUserSessionDeleted:     "STATUS_USER_SESSION_DELETED",
}

// String returns the NTSTATUS name, or the value in hex for codes not in
// the table.
func (s Status) String() string {
	if n, ok := statusNames[s]; ok {
		return n
	}
	return fmt.Sprintf("NTSTATUS(0x%08X)", uint32(s))
}

// IsError reports whether s has the error severity (the top two bits set).
func (s Status) IsError() bool { return s>>30 == 3 }
