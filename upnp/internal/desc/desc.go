// Package desc parses UPnP device descriptions: the XML document a device
// serves at its LOCATION URL, which names the device and lists its services
// with their control and event URLs (UPnP Device Architecture 1.1, §2.3).
//
// The parser is a token loop with limits (package xmlx); it never unmarshals
// into reflective structs. Relative URLs are resolved against URLBase when the
// document has one (UPnP 1.0) and otherwise against the URL the description
// was fetched from (DA 1.1 §2.3, RFC 3986 §5).
package desc

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/BeatGlow/fs/upnp/internal/xmlx"
)

// Limits on a description.
const (
	maxField    = 1024 // bytes kept of one text field
	maxServices = 64   // services kept over all devices
	maxDevices  = 32   // devices, root and embedded
	maxTokens   = 50000
)

// ErrNoContentDirectory reports a description with no ContentDirectory service.
var ErrNoContentDirectory = errors.New("upnp: device has no ContentDirectory service")

// Device is the root device of a description.
type Device struct {
	// UDN is the unique device name, "uuid:..." as the device gives it.
	UDN string

	// FriendlyName is the short name for people.
	FriendlyName string

	// DeviceType is the device type URN, for example
	// "urn:schemas-upnp-org:device:MediaServer:1".
	DeviceType string

	// Manufacturer and ModelName are as advertised.
	Manufacturer string

	// ModelName is the model name as advertised.
	ModelName string

	// Services lists the services of the root device and of embedded
	// devices, in document order.
	Services []Service
}

// Service is one service entry with its URLs resolved.
type Service struct {
	// Type is the service type URN, for example
	// "urn:schemas-upnp-org:service:ContentDirectory:1".
	Type string

	// ID is the service ID.
	ID string

	// Control is the absolute control URL; nil when the entry has none or it
	// does not parse.
	Control *url.URL

	// Event is the absolute event subscription URL, or nil.
	Event *url.URL

	// SCPD is the absolute service description URL, or nil.
	SCPD *url.URL

	// UDN is the UDN of the device that holds the service.
	UDN string
}

// ContentDirectory returns the first ContentDirectory service with a control
// URL, of any version.
func (d *Device) ContentDirectory() (Service, error) {
	for _, s := range d.Services {
		if IsServiceType(s.Type, "ContentDirectory") && s.Control != nil {
			return s, nil
		}
	}
	return Service{}, ErrNoContentDirectory
}

// IsServiceType reports whether typ is "urn:<domain>:service:<name>:<v>" for
// the given name, compared without regard to case.
func IsServiceType(typ, name string) bool {
	parts := strings.Split(typ, ":")
	return len(parts) == 5 && strings.EqualFold(parts[0], "urn") && strings.EqualFold(parts[2], "service") && strings.EqualFold(parts[3], name)
}

// Parse reads a device description from r. base is the URL r came from. The
// caller bounds the bytes of r.
func Parse(r io.Reader, base *url.URL) (*Device, error) {
	x := xmlx.NewReader(r, xmlx.Limits{MaxTokens: maxTokens}, false)
	var (
		d        Device
		urlBase  string
		raw      []rawService
		cur      *rawService
		devices  int
		udnStack []string // UDN of each open device element, "" until seen
		sawRoot  bool
	)
	for {
		tok, err := x.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("upnp: device description: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth := x.Depth()
			name := t.Name.Local
			switch {
			case depth == 1:
				if name != "root" {
					return nil, fmt.Errorf("upnp: device description: document element is <%s>, not <root>", name)
				}
				sawRoot = true
			case depth == 2 && name == "URLBase":
				if urlBase, err = x.Text(maxField); err != nil {
					return nil, err
				}
			case name == "device" && inside(x, "root"):
				if devices++; devices > maxDevices {
					return nil, fmt.Errorf("upnp: device description: %w: more than %d devices", xmlx.ErrLimit, maxDevices)
				}
				udnStack = append(udnStack, "")
			case name == "service" && pathEnds(x, "device", "serviceList") && len(udnStack) > 0:
				if len(raw) >= maxServices {
					if err := x.Skip(); err != nil {
						return nil, err
					}
					continue
				}
				raw = append(raw, rawService{dev: len(udnStack) - 1})
				cur = &raw[len(raw)-1]
			case cur != nil && parentIs(x, "service"):
				v, err := x.Text(maxField)
				if err != nil {
					return nil, err
				}
				cur.set(name, strings.TrimSpace(v))
			case len(udnStack) > 0 && parentIs(x, "device"):
				switch name {
				case "UDN", "friendlyName", "deviceType", "manufacturer", "modelName":
					v, err := x.Text(maxField)
					if err != nil {
						return nil, err
					}
					v = strings.TrimSpace(v)
					if name == "UDN" {
						udnStack[len(udnStack)-1] = v
					}
					if len(udnStack) == 1 {
						d.set(name, v)
					}
				}
			}
		case xml.EndElement:
			switch {
			case t.Name.Local == "service" && cur != nil:
				cur = nil
			case t.Name.Local == "device" && len(udnStack) > 0:
				// Services are tagged with their device's index; the
				// UDN is known once the device element is complete.
				i := len(udnStack) - 1
				for j := range raw {
					if raw[j].dev == i && raw[j].udn == "" {
						raw[j].udn = udnStack[i]
						raw[j].dev = -1
					}
				}
				udnStack = udnStack[:i]
			}
		}
	}
	if !sawRoot {
		return nil, errors.New("upnp: device description: empty document")
	}
	if d.UDN == "" {
		return nil, errors.New("upnp: device description: root device has no UDN")
	}
	b := base
	if urlBase != "" {
		if u, err := url.Parse(urlBase); err == nil && u.IsAbs() {
			b = u
		}
	}
	for _, s := range raw {
		d.Services = append(d.Services, Service{
			Type:    s.typ,
			ID:      s.id,
			Control: resolve(b, s.control),
			Event:   resolve(b, s.event),
			SCPD:    resolve(b, s.scpd),
			UDN:     s.udn,
		})
	}
	return &d, nil
}

// inside reports whether the element just opened has an ancestor named name.
func inside(x *xmlx.Reader, name string) bool {
	p := x.Path()
	for i := len(p) - 2; i >= 0; i-- {
		if p[i].Local == name {
			return true
		}
	}
	return false
}

// pathEnds reports whether the ancestors of the element just opened end
// with names, outermost first.
func pathEnds(x *xmlx.Reader, names ...string) bool {
	p := x.Path()
	if len(p) < len(names)+1 {
		return false
	}
	p = p[len(p)-1-len(names) : len(p)-1]
	for i, n := range names {
		if p[i].Local != n {
			return false
		}
	}
	return true
}

// parentIs reports whether the element just opened is a child of name.
func parentIs(x *xmlx.Reader, name string) bool {
	p := x.Path()
	return len(p) >= 2 && p[len(p)-2].Local == name
}

func (d *Device) set(name, v string) {
	switch name {
	case "UDN":
		d.UDN = v
	case "friendlyName":
		d.FriendlyName = v
	case "deviceType":
		d.DeviceType = v
	case "manufacturer":
		d.Manufacturer = v
	case "modelName":
		d.ModelName = v
	}
}

type rawService struct {
	dev                           int // index in the device stack while open, -1 after
	udn                           string
	typ, id, control, event, scpd string
}

func (s *rawService) set(name, v string) {
	switch name {
	case "serviceType":
		s.typ = v
	case "serviceId":
		s.id = v
	case "controlURL":
		s.control = v
	case "eventSubURL":
		s.event = v
	case "SCPDURL":
		s.scpd = v
	}
}

// resolve returns ref resolved against base, or nil when ref is empty or
// does not parse.
func resolve(base *url.URL, ref string) *url.URL {
	if ref == "" {
		return nil
	}
	u, err := url.Parse(ref)
	if err != nil {
		return nil
	}
	if base == nil {
		if !u.IsAbs() {
			return nil
		}
		return u
	}
	return base.ResolveReference(u)
}
