package ctrl

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Limits on what one reply may hold. The server is not trusted.
const (
	// MaxLineLength is the longest reply line accepted, in bytes,
	// including the line end.
	MaxLineLength = 4096

	// DefaultMaxLines is the default bound on the lines of a multi-line
	// reply.
	DefaultMaxLines = 256
)

// ErrMalformed matches replies that break RFC 959 §4.2: a line without a
// three-digit code, a line that is too long, or too many lines.
var ErrMalformed = errors.New("ftp: malformed reply")

// Reply is one complete server reply.
type Reply struct {
	// Code is the three-digit reply code.
	Code int

	// Lines holds the text of each line. The first line has the code and
	// separator removed, and so does the last line of a multi-line reply;
	// the lines between are kept as sent, except for the line end.
	Lines []string
}

// Msg returns the text of the reply on one line, the lines joined by
// spaces.
func (r Reply) Msg() string {
	if len(r.Lines) == 1 {
		return r.Lines[0]
	}
	return strings.Join(r.Lines, " ")
}

// Class returns the first digit of the code: 1 for preliminary, 2 for
// completion, 3 for intermediate, 4 for transient and 5 for permanent
// negative replies.
func (r Reply) Class() int { return r.Code / 100 }

// Positive reports whether the code is 1yz, 2yz or 3yz.
func (r Reply) Positive() bool { return r.Code >= 100 && r.Code < 400 }

// String formats the reply for error messages.
func (r Reply) String() string { return fmt.Sprintf("%d %s", r.Code, r.Msg()) }

// ReadReply reads one reply from br. RFC 959 §4.2: a reply starts with a
// three-digit code; "ddd-" begins a multi-line reply, which ends at a line
// that starts with the same code followed by a space. Lines between may
// hold anything, including other codes. Lines end in CRLF or a bare LF.
//
// br's buffer must be at least [MaxLineLength] bytes, so that a longer line
// fails with [ErrMalformed] instead of being read in pieces. maxLines bounds
// the lines of the reply; a value below 1 means [DefaultMaxLines].
func ReadReply(br *bufio.Reader, maxLines int) (Reply, error) {
	if maxLines < 1 {
		maxLines = DefaultMaxLines
	}
	line, err := readLine(br)
	if err != nil {
		return Reply{}, err
	}
	code, sep, ok := parseCode(line)
	if !ok {
		return Reply{}, fmt.Errorf("%w: line %q does not start with a code", ErrMalformed, clip(line))
	}
	if sep == ' ' {
		return Reply{Code: code, Lines: []string{text(line)}}, nil
	}
	return readMulti(br, maxLines, code, line)
}

// readMulti reads the rest of a multi-line reply whose first line is first.
// The text of all lines goes into one string, which the lines slice, so a
// reply costs two allocations whatever its length.
func readMulti(br *bufio.Reader, maxLines, code int, first []byte) (Reply, error) {
	var (
		textScratch [2048]byte
		endScratch  [64]int
	)
	buf := append(textScratch[:0], textBytes(first)...)
	ends := append(endScratch[:0], len(buf))
	for {
		if len(ends) >= maxLines {
			return Reply{}, fmt.Errorf("%w: more than %d lines", ErrMalformed, maxLines)
		}
		line, err := readLine(br)
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return Reply{}, err
		}
		last := false
		if c, s, ok := parseCode(line); ok && c == code && s == ' ' {
			line, last = textBytes(line), true
		}
		buf = append(buf, line...)
		ends = append(ends, len(buf))
		if last {
			break
		}
	}
	all := string(buf)
	lines := make([]string, len(ends))
	start := 0
	for i, end := range ends {
		lines[i] = all[start:end]
		start = end
	}
	return Reply{Code: code, Lines: lines}, nil
}

// ParseReply reads one reply from b, as [ReadReply] does. It is for tests
// and fuzzing.
func ParseReply(b []byte, maxLines int) (Reply, error) {
	return ReadReply(bufio.NewReaderSize(bytes.NewReader(b), MaxLineLength), maxLines)
}

// readLine returns one line without its line end. A final line without a
// line end is an error, since the reply is incomplete.
func readLine(br *bufio.Reader) ([]byte, error) {
	line, err := br.ReadSlice('\n')
	switch {
	case errors.Is(err, bufio.ErrBufferFull):
		return nil, fmt.Errorf("%w: line longer than %d bytes", ErrMalformed, MaxLineLength)
	case err != nil && len(line) > 0:
		return nil, io.ErrUnexpectedEOF
	case err != nil:
		return nil, err
	}
	line = line[:len(line)-1]
	if n := len(line); n > 0 && line[n-1] == '\r' {
		line = line[:n-1]
	}
	return line, nil
}

// parseCode parses "ddd" followed by a space or a hyphen. A line of exactly
// three digits counts as "ddd " with no text, as some servers send.
func parseCode(line []byte) (code int, sep byte, ok bool) {
	if len(line) < 3 {
		return 0, 0, false
	}
	for _, c := range line[:3] {
		if c < '0' || c > '9' {
			return 0, 0, false
		}
	}
	code = int(line[0]-'0')*100 + int(line[1]-'0')*10 + int(line[2]-'0')
	if code < 100 || code > 599 {
		return 0, 0, false
	}
	if len(line) == 3 {
		return code, ' ', true
	}
	if line[3] != ' ' && line[3] != '-' {
		return 0, 0, false
	}
	return code, line[3], true
}

// text returns the part of a coded line after "ddd ".
func text(line []byte) string { return string(textBytes(line)) }

// textBytes returns the part of a coded line after "ddd ".
func textBytes(line []byte) []byte {
	if len(line) <= 4 {
		return nil
	}
	return line[4:]
}

// clip shortens server text for error messages.
func clip(b []byte) string {
	const n = 64
	if len(b) > n {
		return string(b[:n]) + "..."
	}
	return string(b)
}
