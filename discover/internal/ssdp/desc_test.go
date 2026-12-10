package ssdp

import (
	"strings"
	"testing"
)

func TestParseDescription(t *testing.T) {
	t.Parallel()
	deep := strings.Repeat("<a>", maxXMLDepth+1)
	tests := []struct {
		name    string
		in      string
		want    description
		wantErr bool
	}{
		{"full", descXML("uuid:1", "  My  Server  ", true),
			description{udn: "uuid:1", friendlyName: "My  Server", deviceType: mediaServer1, manufacturer: "Acme", modelName: "Box 1", contentDirectory: true}, false},
		{"no content directory", descXML("uuid:1", "n", false),
			description{udn: "uuid:1", friendlyName: "n", deviceType: mediaServer1, manufacturer: "Acme", modelName: "Box 1"}, false},
		{"embedded device fields ignored", `<root><device><UDN>uuid:1</UDN><friendlyName>root</friendlyName><deviceList><device><UDN>uuid:2</UDN><friendlyName>child</friendlyName><serviceList><service><serviceType>urn:x:service:ContentDirectory:1</serviceType></service></serviceList></device></deviceList></device></root>`,
			description{udn: "uuid:1", friendlyName: "root", contentDirectory: true}, false},
		{"namespace prefix", `<d:root xmlns:d="x"><d:device><d:UDN>uuid:1</d:UDN><d:friendlyName>n</d:friendlyName></d:device></d:root>`,
			description{udn: "uuid:1", friendlyName: "n"}, false},
		{"missing UDN", `<root><device><friendlyName>n</friendlyName></device></root>`, description{}, true},
		{"missing name", `<root><device><UDN>uuid:1</UDN></device></root>`, description{}, true},
		{"not xml", "garbage", description{}, true},
		{"truncated", `<root><device><UDN>uuid:1</UDN><friendlyName>n`, description{}, true},
		{"too deep", deep, description{}, true},
		{"empty", "", description{}, true},
		{"too many tokens", "<root>" + strings.Repeat("<a/>", maxXMLTokens), description{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseDescription(strings.NewReader(tt.in))
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && got != tt.want {
				t.Errorf("got %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestClean(t *testing.T) {
	t.Parallel()
	if got := clean("a\x00b\n\xffc ", 100); got != "abc" {
		t.Errorf("clean = %q", got)
	}
	if got := clean("ééé", 3); got != "é" {
		t.Errorf("clean truncated = %q, want one rune", got)
	}
}

func FuzzDescription(f *testing.F) {
	f.Add(descXML("uuid:1", "n", true))
	f.Add(`<root><device><UDN>uuid:1</UDN><friendlyName>n</friendlyName></device></root>`)
	f.Fuzz(func(t *testing.T, s string) {
		d, err := parseDescription(strings.NewReader(s))
		if err == nil && (d.udn == "" || d.friendlyName == "" || len(d.friendlyName) > maxFieldLen) {
			t.Fatalf("accepted %+v", d)
		}
	})
}
