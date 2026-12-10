package wire

import "fmt"

// Extension is a name and data pair, used in INIT, VERSION and ATTRS.
type Extension struct {
	Name string
	Data string
}

// Attrs is the ATTRS compound type (draft §5). Flags says which fields are
// present; the encoder writes exactly the fields Flags names, so a decoded
// value round-trips to the same bytes.
type Attrs struct {
	Flags    uint32
	Size     uint64
	UID      uint32
	GID      uint32
	Perm     uint32
	ATime    uint32
	MTime    uint32
	Extended []Extension
}

// HasSize reports whether Size is present.
func (a *Attrs) HasSize() bool { return a.Flags&AttrSize != 0 }

// HasPerm reports whether Perm is present.
func (a *Attrs) HasPerm() bool { return a.Flags&AttrPermissions != 0 }

// HasTimes reports whether ATime and MTime are present.
func (a *Attrs) HasTimes() bool { return a.Flags&AttrACModTime != 0 }

// HasOwner reports whether UID and GID are present.
func (a *Attrs) HasOwner() bool { return a.Flags&AttrUIDGID != 0 }

// IsDir reports whether Perm is present and names a directory.
func (a *Attrs) IsDir() bool { return a.HasPerm() && a.Perm&ModeTypeMask == ModeDir }

// IsSymlink reports whether Perm is present and names a symbolic link.
func (a *Attrs) IsSymlink() bool { return a.HasPerm() && a.Perm&ModeTypeMask == ModeSymlink }

// Attrs appends a to the encoder.
func (e *Encoder) Attrs(a *Attrs) {
	e.Uint32(a.Flags)
	if a.Flags&AttrSize != 0 {
		e.Uint64(a.Size)
	}
	if a.Flags&AttrUIDGID != 0 {
		e.Uint32(a.UID)
		e.Uint32(a.GID)
	}
	if a.Flags&AttrPermissions != 0 {
		e.Uint32(a.Perm)
	}
	if a.Flags&AttrACModTime != 0 {
		e.Uint32(a.ATime)
		e.Uint32(a.MTime)
	}
	if a.Flags&AttrExtended != 0 {
		e.Uint32(uint32(len(a.Extended))) //nolint:gosec // bounded by the caller
		for _, x := range a.Extended {
			e.String(x.Name)
			e.String(x.Data)
		}
	}
}

// Attrs reads an ATTRS value. A flag outside the five defined in version 3
// is an error: the layout of what follows is unknown.
func (d *Decoder) Attrs() Attrs {
	var a Attrs
	a.Flags = d.Uint32()
	if d.err != nil {
		return Attrs{}
	}
	if a.Flags&^attrKnown != 0 {
		d.fail(fmt.Errorf("%w: unknown flags %#x", ErrBadAttrs, a.Flags&^attrKnown))
		return Attrs{}
	}
	if a.Flags&AttrSize != 0 {
		a.Size = d.Uint64()
	}
	if a.Flags&AttrUIDGID != 0 {
		a.UID = d.Uint32()
		a.GID = d.Uint32()
	}
	if a.Flags&AttrPermissions != 0 {
		a.Perm = d.Uint32()
	}
	if a.Flags&AttrACModTime != 0 {
		a.ATime = d.Uint32()
		a.MTime = d.Uint32()
	}
	if a.Flags&AttrExtended != 0 {
		a.Extended = d.extensions("attribute extensions")
	}
	if d.err != nil {
		return Attrs{}
	}
	return a
}

// extensions reads a count followed by that many name and data pairs.
func (d *Decoder) extensions(what string) []Extension {
	n := d.count(d.lim.MaxExtensions, 8, what)
	if n == 0 {
		return nil
	}
	out := make([]Extension, 0, n)
	for range n {
		name := d.String()
		data := d.String()
		if d.err != nil {
			return nil
		}
		out = append(out, Extension{Name: name, Data: data})
	}
	return out
}

// extensionsToEnd reads name and data pairs until the data ends, as INIT and
// VERSION do (they carry no count).
func (d *Decoder) extensionsToEnd() []Extension {
	var out []Extension
	for d.err == nil && len(d.b) > 0 {
		if len(out) >= int(d.lim.MaxExtensions) {
			d.fail(fmt.Errorf("%w: more than %d extensions", ErrTooLong, d.lim.MaxExtensions))
			return nil
		}
		name := d.String()
		data := d.String()
		if d.err != nil {
			return nil
		}
		out = append(out, Extension{Name: name, Data: data})
	}
	return out
}
