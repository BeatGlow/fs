//go:build integration

package sftp_test

// testSigner is a throwaway ed25519 private key that no server knows. It
// stands in for "a different host key" in the host key tests.
var testSigner = []byte(`-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACDSSPg8NtrpeQBpOWKZfNOr6GOvPVJdAShc5sCYTHT5igAAAJixqGYLsahm
CwAAAAtzc2gtZWQyNTUxOQAAACDSSPg8NtrpeQBpOWKZfNOr6GOvPVJdAShc5sCYTHT5ig
AAAEBN/PlXEIxmQHghhbaSbcvp21Ia+nTWOq1iEAQ5Zwoyh9JI+Dw22ul5AGk5Ypl806vo
Y689Ul0BKFzmwJhMdPmKAAAAEHRlc3RAaW50ZWdyYXRpb24BAgMEBQ==
-----END OPENSSH PRIVATE KEY-----
`)
