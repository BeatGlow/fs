package didl

// Constants of [Object.Size], in bytes on a 64-bit platform. They are
// estimates: TestSizeTracksHeap checks that the heap an object keeps is not
// more than about three times what Size reports.
const (
	// objectOverhead is the Object struct (288 bytes, one size class), the
	// pointer to it in a result slice, and a little allocator slack.
	objectOverhead = 304

	// resOverhead is one Res struct, 80 bytes.
	resOverhead = 80

	// extraOverhead is the map header of Object.Extra; extraKeyOverhead is
	// the bucket slot, key header and value slice header of one key;
	// extraValueOverhead is the string header of one value.
	extraOverhead      = 48
	extraKeyOverhead   = 64
	extraValueOverhead = 16
)

// Size estimates the heap the object keeps, in bytes: a fixed overhead for
// the struct, the length of every string, and the headers of resources and
// extra properties. A hostile document can make an object cost many times
// the size of its text (a bare <item id="1"/> keeps about 300 bytes), so
// limits on retained memory use Size, not the length of the document.
func (o *Object) Size() int {
	n := objectOverhead
	for _, s := range []string{o.ID, o.ParentID, o.RefID, o.Title, o.Class, o.Creator, o.Date, o.Artist, o.AlbumArtist, o.Album, o.Genre, o.AlbumArtURI, o.ObjectUpdateID, o.ContainerUpdateID} {
		n += len(s)
	}
	for i := range o.Res {
		n += resOverhead + len(o.Res[i].URL) + len(o.Res[i].ProtocolInfo)
	}
	if o.Extra != nil {
		n += extraOverhead
	}
	for k, vs := range o.Extra {
		n += extraKeyOverhead + len(k)
		for _, v := range vs {
			n += extraValueOverhead + len(v)
		}
	}
	return n
}
