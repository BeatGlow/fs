package desc

import (
	"bytes"
	"errors"
	"net/url"
	"strings"
	"testing"
)

const sample = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <specVersion><major>1</major><minor>0</minor></specVersion>
 %URLBASE%
 <device>
  <deviceType>urn:schemas-upnp-org:device:MediaServer:1</deviceType>
  <friendlyName> My NAS </friendlyName>
  <manufacturer>Acme</manufacturer>
  <modelName>Box</modelName>
  <UDN>uuid:root-1</UDN>
  <vendorThing><deep><serviceList><service><serviceType>bogus</serviceType></service></serviceList></deep></vendorThing>
  <serviceList>
   <service>
    <serviceType>urn:schemas-upnp-org:service:ConnectionManager:1</serviceType>
    <serviceId>urn:upnp-org:serviceId:ConnectionManager</serviceId>
    <controlURL>/cm/ctl</controlURL>
   </service>
  </serviceList>
  <deviceList>
   <device>
    <deviceType>urn:schemas-upnp-org:device:Embedded:1</deviceType>
    <friendlyName>Inner</friendlyName>
    <serviceList>
     <service>
      <serviceType>urn:schemas-upnp-org:service:ContentDirectory:3</serviceType>
      <serviceId>urn:upnp-org:serviceId:ContentDirectory</serviceId>
      <controlURL>cd/ctl</controlURL>
      <eventSubURL>http://other:9/evt</eventSubURL>
      <SCPDURL>/cd.xml</SCPDURL>
     </service>
    </serviceList>
    <UDN>uuid:inner-2</UDN>
   </device>
  </deviceList>
 </device>
</root>`

func TestParse(t *testing.T) {
	t.Parallel()
	base, _ := url.Parse("http://10.0.0.5:8200/desc/root.xml")
	for _, tc := range []struct {
		name        string
		urlBase     string
		wantControl string
	}{
		{"relative to fetch URL", "", "http://10.0.0.5:8200/desc/cd/ctl"},
		{"URLBase", "<URLBase>http://10.0.0.5:9000/base/</URLBase>", "http://10.0.0.5:9000/base/cd/ctl"},
		{"relative URLBase ignored", "<URLBase>/x/</URLBase>", "http://10.0.0.5:8200/desc/cd/ctl"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc := strings.Replace(sample, "%URLBASE%", tc.urlBase, 1)
			d, err := Parse(strings.NewReader(doc), base)
			if err != nil {
				t.Fatal(err)
			}
			if d.UDN != "uuid:root-1" || d.FriendlyName != "My NAS" || d.Manufacturer != "Acme" || d.ModelName != "Box" || !strings.HasSuffix(d.DeviceType, "MediaServer:1") {
				t.Errorf("device = %+v", d)
			}
			if len(d.Services) != 2 {
				t.Fatalf("%d services, want 2 (vendor elements must be ignored)", len(d.Services))
			}
			cd, err := d.ContentDirectory()
			if err != nil {
				t.Fatal(err)
			}
			if cd.Control.String() != tc.wantControl {
				t.Errorf("control = %s, want %s", cd.Control, tc.wantControl)
			}
			if cd.Event.String() != "http://other:9/evt" || cd.UDN != "uuid:inner-2" || cd.SCPD == nil {
				t.Errorf("service = %+v", cd)
			}
			if d.Services[0].UDN != "uuid:root-1" {
				t.Errorf("root service UDN = %q", d.Services[0].UDN)
			}
		})
	}
}

func TestParseErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		doc  string
	}{
		{"empty", ""},
		{"wrong root", "<html/>"},
		{"no UDN", "<root><device><friendlyName>x</friendlyName></device></root>"},
		{"broken", "<root><device>"},
		{"too many devices", "<root><device><UDN>u</UDN><deviceList>" + strings.Repeat("<device/>", 40) + "</deviceList></device></root>"},
	} {
		if _, err := Parse(strings.NewReader(tc.doc), nil); err == nil {
			t.Errorf("%s: Parse succeeded", tc.name)
		}
	}
	d, err := Parse(strings.NewReader("<root><device><UDN>u</UDN></device></root>"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ContentDirectory(); !errors.Is(err, ErrNoContentDirectory) {
		t.Errorf("ContentDirectory = %v", err)
	}
}

func TestWrongRootNameIsCut(t *testing.T) {
	t.Parallel()
	name := strings.Repeat("a", 500)
	_, err := Parse(strings.NewReader("<"+name+"/>"), nil)
	if err == nil {
		t.Fatal("Parse succeeded")
	}
	if msg := err.Error(); len(msg) > 200 {
		t.Errorf("error is %d bytes, want the element name cut: %q", len(msg), msg)
	}
}

func TestContentDirectories(t *testing.T) {
	t.Parallel()
	svc := func(typ, ctl string) string {
		return "<service><serviceType>" + typ + "</serviceType><controlURL>" + ctl + "</controlURL></service>"
	}
	doc := "<root><device><UDN>u</UDN><serviceList>" +
		svc("urn:schemas-upnp-org:service:ContentDirectory:1", "/a") +
		svc("urn:schemas-upnp-org:service:ConnectionManager:1", "/m") +
		svc("urn:schemas-upnp-org:service:ContentDirectory:1", "") +
		svc("urn:schemas-upnp-org:service:ContentDirectory:2", "/b") +
		"</serviceList></device></root>"
	d, err := Parse(strings.NewReader(doc), &url.URL{Scheme: "http", Host: "h"})
	if err != nil {
		t.Fatal(err)
	}
	all := d.ContentDirectories()
	if len(all) != 2 || all[0].Control == nil || all[0].Control.Path != "/a" || all[1].Control.Path != "/b" {
		t.Errorf("ContentDirectories = %+v, want /a then /b", all)
	}
	if first, err := d.ContentDirectory(); err != nil || first.Control.Path != "/a" {
		t.Errorf("ContentDirectory = %+v, %v", first, err)
	}
}

func TestServiceCap(t *testing.T) {
	t.Parallel()
	svc := "<service><serviceType>urn:x:service:Other:1</serviceType></service>"
	doc := "<root><device><UDN>u</UDN><serviceList>" + strings.Repeat(svc, 100) + "</serviceList></device></root>"
	d, err := Parse(strings.NewReader(doc), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Services) != maxServices {
		t.Errorf("%d services kept, want %d", len(d.Services), maxServices)
	}
}

func TestIsServiceType(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		typ  string
		want bool
	}{
		{"urn:schemas-upnp-org:service:ContentDirectory:1", true},
		{"URN:vendor:SERVICE:contentdirectory:4", true},
		{"urn:schemas-upnp-org:device:ContentDirectory:1", false},
		{"ContentDirectory", false},
	} {
		if got := IsServiceType(tc.typ, "ContentDirectory"); got != tc.want {
			t.Errorf("IsServiceType(%q) = %v", tc.typ, got)
		}
	}
	base, _ := url.Parse("http://h/")
	if resolve(base, "") != nil || resolve(base, "%zz") != nil || resolve(nil, "/rel") != nil || resolve(nil, "http://a/b") == nil {
		t.Error("resolve edge cases")
	}
}

func FuzzDescription(f *testing.F) {
	f.Add([]byte(strings.Replace(sample, "%URLBASE%", "", 1)))
	f.Add([]byte("<root><device><UDN>u</UDN><deviceList><device><serviceList><service><controlURL>x</controlURL></service></serviceList></device></deviceList></device></root>"))
	base, _ := url.Parse("http://h:1/d.xml")
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := Parse(bytes.NewReader(b), base)
		if err != nil {
			return
		}
		if d.UDN == "" || len(d.Services) > maxServices {
			t.Errorf("accepted %+v", d)
		}
	})
}
