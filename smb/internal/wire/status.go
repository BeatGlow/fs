package wire

import "fmt"

// Status is an NTSTATUS value (MS-ERREF section 2.3).
type Status uint32

// NTSTATUS values the client handles, from MS-ERREF section 2.3.1. The
// table grows with the operations the client implements.
const (
	StatusSuccess                Status = 0x00000000
	StatusPending                Status = 0x00000103
	StatusNotifyCleanup          Status = 0x0000010B
	StatusNotifyEnumDir          Status = 0x0000010C
	StatusBufferOverflow         Status = 0x80000005
	StatusNoMoreFiles            Status = 0x80000006
	StatusStoppedOnSymlink       Status = 0x8000002D
	statusInvalidInfoClass       Status = 0xC0000003
	statusInfoLengthMismatch     Status = 0xC0000004
	statusInvalidParameter       Status = 0xC000000D
	StatusNoSuchFile             Status = 0xC000000F
	statusInvalidDeviceRequest   Status = 0xC0000010
	StatusEndOfFile              Status = 0xC0000011
	StatusMoreProcessingRequired Status = 0xC0000016
	StatusAccessDenied           Status = 0xC0000022
	statusBufferTooSmall         Status = 0xC0000023
	StatusObjectNameInvalid      Status = 0xC0000033
	StatusObjectNameNotFound     Status = 0xC0000034
	StatusObjectPathNotFound     Status = 0xC000003A
	StatusObjectPathSyntaxBad    Status = 0xC000003B
	StatusSharingViolation       Status = 0xC0000043
	StatusDeletePending          Status = 0xC0000056
	StatusNoSuchUser             Status = 0xC0000064
	StatusWrongPassword          Status = 0xC000006A
	StatusLogonFailure           Status = 0xC000006D
	StatusAccountRestriction     Status = 0xC000006E
	StatusInvalidLogonHours      Status = 0xC000006F
	StatusInvalidWorkstation     Status = 0xC0000070
	StatusPasswordExpired        Status = 0xC0000071
	StatusAccountDisabled        Status = 0xC0000072
	StatusFileIsADirectory       Status = 0xC00000BA
	StatusNotSupported           Status = 0xC00000BB
	StatusBadNetworkPath         Status = 0xC00000BE
	StatusNetworkNameDeleted     Status = 0xC00000C9
	StatusNetworkAccessDenied    Status = 0xC00000CA
	StatusBadNetworkName         Status = 0xC00000CC
	statusRequestNotAccepted     Status = 0xC00000D0
	StatusNotADirectory          Status = 0xC0000103
	statusCancelled              Status = 0xC0000120
	StatusCannotDelete           Status = 0xC0000121
	StatusFileDeleted            Status = 0xC0000123
	statusFileClosed             Status = 0xC0000128
	StatusAccountExpired         Status = 0xC0000193
	StatusUserSessionDeleted     Status = 0xC0000203
	statusInsuffServerResources  Status = 0xC0000205
	StatusPasswordMustChange     Status = 0xC0000224
	StatusNotFound               Status = 0xC0000225
	StatusAccountLockedOut       Status = 0xC0000234
	StatusPathNotCovered         Status = 0xC0000257
	StatusNetworkSessionExpired  Status = 0xC000035C
)

var statusNames = map[Status]string{
	StatusSuccess:                "STATUS_SUCCESS",
	StatusPending:                "STATUS_PENDING",
	StatusNotifyCleanup:          "STATUS_NOTIFY_CLEANUP",
	StatusNotifyEnumDir:          "STATUS_NOTIFY_ENUM_DIR",
	StatusBufferOverflow:         "STATUS_BUFFER_OVERFLOW",
	StatusNoMoreFiles:            "STATUS_NO_MORE_FILES",
	StatusStoppedOnSymlink:       "STATUS_STOPPED_ON_SYMLINK",
	statusInvalidInfoClass:       "STATUS_INVALID_INFO_CLASS",
	statusInfoLengthMismatch:     "STATUS_INFO_LENGTH_MISMATCH",
	statusInvalidParameter:       "STATUS_INVALID_PARAMETER",
	StatusNoSuchFile:             "STATUS_NO_SUCH_FILE",
	statusInvalidDeviceRequest:   "STATUS_INVALID_DEVICE_REQUEST",
	StatusEndOfFile:              "STATUS_END_OF_FILE",
	StatusMoreProcessingRequired: "STATUS_MORE_PROCESSING_REQUIRED",
	StatusAccessDenied:           "STATUS_ACCESS_DENIED",
	statusBufferTooSmall:         "STATUS_BUFFER_TOO_SMALL",
	StatusObjectNameInvalid:      "STATUS_OBJECT_NAME_INVALID",
	StatusObjectNameNotFound:     "STATUS_OBJECT_NAME_NOT_FOUND",
	StatusObjectPathNotFound:     "STATUS_OBJECT_PATH_NOT_FOUND",
	StatusObjectPathSyntaxBad:    "STATUS_OBJECT_PATH_SYNTAX_BAD",
	StatusSharingViolation:       "STATUS_SHARING_VIOLATION",
	StatusDeletePending:          "STATUS_DELETE_PENDING",
	StatusNoSuchUser:             "STATUS_NO_SUCH_USER",
	StatusWrongPassword:          "STATUS_WRONG_PASSWORD",
	StatusLogonFailure:           "STATUS_LOGON_FAILURE",
	StatusAccountRestriction:     "STATUS_ACCOUNT_RESTRICTION",
	StatusInvalidLogonHours:      "STATUS_INVALID_LOGON_HOURS",
	StatusInvalidWorkstation:     "STATUS_INVALID_WORKSTATION",
	StatusPasswordExpired:        "STATUS_PASSWORD_EXPIRED",
	StatusAccountDisabled:        "STATUS_ACCOUNT_DISABLED",
	StatusFileIsADirectory:       "STATUS_FILE_IS_A_DIRECTORY",
	StatusNotSupported:           "STATUS_NOT_SUPPORTED",
	StatusBadNetworkPath:         "STATUS_BAD_NETWORK_PATH",
	StatusNetworkNameDeleted:     "STATUS_NETWORK_NAME_DELETED",
	StatusNetworkAccessDenied:    "STATUS_NETWORK_ACCESS_DENIED",
	StatusBadNetworkName:         "STATUS_BAD_NETWORK_NAME",
	statusRequestNotAccepted:     "STATUS_REQUEST_NOT_ACCEPTED",
	StatusNotADirectory:          "STATUS_NOT_A_DIRECTORY",
	statusCancelled:              "STATUS_CANCELLED",
	StatusCannotDelete:           "STATUS_CANNOT_DELETE",
	StatusFileDeleted:            "STATUS_FILE_DELETED",
	statusFileClosed:             "STATUS_FILE_CLOSED",
	StatusAccountExpired:         "STATUS_ACCOUNT_EXPIRED",
	StatusUserSessionDeleted:     "STATUS_USER_SESSION_DELETED",
	statusInsuffServerResources:  "STATUS_INSUFF_SERVER_RESOURCES",
	StatusPasswordMustChange:     "STATUS_PASSWORD_MUST_CHANGE",
	StatusNotFound:               "STATUS_NOT_FOUND",
	StatusAccountLockedOut:       "STATUS_ACCOUNT_LOCKED_OUT",
	StatusPathNotCovered:         "STATUS_PATH_NOT_COVERED",
	StatusNetworkSessionExpired:  "STATUS_NETWORK_SESSION_EXPIRED",
}

// String returns the NTSTATUS name, or the value in hex for codes not in
// the table.
func (s Status) String() string {
	if n, ok := statusNames[s]; ok {
		return n
	}
	return fmt.Sprintf("NTSTATUS(0x%08X)", uint32(s))
}

// isError reports whether s has the error severity (the top two bits set).
func (s Status) isError() bool { return s>>30 == 3 }
