package mdns

import (
	"errors"
	"net/netip"

	"golang.org/x/net/dns/dnsmessage"
)

// record is one resource record we care about, decoded and normalised.
type record struct {
	// name is the owner name, ASCII lower-cased, with trailing dot.
	name string

	// typ is the record type.
	typ dnsmessage.Type

	// ttl is the TTL in seconds (0 is a goodbye).
	ttl uint32

	// flush is the cache-flush bit (RFC 6762 section 10.2).
	flush bool

	// ptr is the PTR target as received.
	ptr string

	// srv is the SRV data.
	srv dnsmessage.SRVResource

	// txt holds the TXT strings.
	txt []string

	// addr is the A or AAAA address.
	addr netip.Addr
}

const (
	maxTTL        = 7200 // seconds; longer TTLs are capped
	classMask     = 0x7fff
	cacheFlushBit = 0x8000
	maxNameLen    = 255
)

// parseResponse decodes an mDNS response into the records of its answer and
// additional sections, ordered PTR first, then SRV and TXT, then addresses, so
// that applying them in order never needs a record before the one that
// introduces it. It returns false when data is not a standards-conforming
// response (a query, a non-zero opcode or response code, or a header that
// does not parse). A message that turns bad part-way yields the records
// before the bad one. At most maxRecords records are examined.
func parseResponse(data []byte, maxRecords int) ([]record, bool) {
	var p dnsmessage.Parser
	h, err := p.Start(data)
	if err != nil || !h.Response || h.OpCode != 0 || h.RCode != dnsmessage.RCodeSuccess {
		return nil, false
	}
	if p.SkipAllQuestions() != nil {
		return nil, true
	}
	var recs []record
	seen := 0
	collect := func(header func() (dnsmessage.ResourceHeader, error), skip func() error) bool {
		for {
			rh, err := header()
			if err != nil {
				// ErrSectionDone ends the section; anything else ends parsing.
				return errors.Is(err, dnsmessage.ErrSectionDone)
			}
			seen++
			if seen > maxRecords {
				return false
			}
			r, ok := decodeRecord(&p, rh)
			if !ok {
				if skip() != nil {
					return false
				}
				continue
			}
			recs = append(recs, r)
		}
	}
	if collect(p.AnswerHeader, p.SkipAnswer) && p.SkipAllAuthorities() == nil {
		collect(p.AdditionalHeader, p.SkipAdditional)
	}
	order := func(t dnsmessage.Type) int {
		switch t {
		case dnsmessage.TypePTR:
			return 0
		case dnsmessage.TypeSRV, dnsmessage.TypeTXT:
			return 1
		default:
			return 2
		}
	}
	// Stable insertion by class keeps arrival order within a class.
	out := make([]record, 0, len(recs))
	for c := range 3 {
		for _, r := range recs {
			if order(r.typ) == c {
				out = append(out, r)
			}
		}
	}
	return out, true
}

// decodeRecord reads the body of the record whose header is rh. It returns
// false (and leaves the body unread) for records that are not IN class or
// not one of PTR, SRV, TXT, A, AAAA, or whose data does not parse.
func decodeRecord(p *dnsmessage.Parser, rh dnsmessage.ResourceHeader) (record, bool) {
	r := record{
		name:  asciiLower(rh.Name.String()),
		typ:   rh.Type,
		ttl:   min(rh.TTL, maxTTL),
		flush: rh.Class&cacheFlushBit != 0,
	}
	if rh.TTL > 1<<31-1 { // RFC 2181 section 8: a TTL with the top bit set is 0.
		r.ttl = 0
	}
	if rh.Class&classMask != dnsmessage.ClassINET || len(r.name) > maxNameLen {
		return record{}, false
	}
	switch rh.Type {
	case dnsmessage.TypePTR:
		v, err := p.PTRResource()
		if err != nil {
			return record{}, false
		}
		r.ptr = v.PTR.String()
	case dnsmessage.TypeSRV:
		v, err := p.SRVResource()
		if err != nil {
			return record{}, false
		}
		r.srv = v
	case dnsmessage.TypeTXT:
		v, err := p.TXTResource()
		if err != nil {
			return record{}, false
		}
		r.txt = v.TXT
	case dnsmessage.TypeA:
		v, err := p.AResource()
		if err != nil {
			return record{}, false
		}
		r.addr = netip.AddrFrom4(v.A)
	case dnsmessage.TypeAAAA:
		v, err := p.AAAAResource()
		if err != nil {
			return record{}, false
		}
		r.addr = netip.AddrFrom16(v.AAAA)
	default:
		return record{}, false
	}
	return r, true
}

// question is one query question.
type question struct {
	name string
	typ  dnsmessage.Type
}

// knownAnswer is a PTR we already hold, listed in a query so responders do
// not repeat it (RFC 6762 section 7.1).
type knownAnswer struct {
	name, ptr string
	ttl       uint32
}

// maxQuerySize keeps queries well under the typical 1500 byte MTU.
const maxQuerySize = 1200

// buildQueries packs qs and known answers into as few query messages as fit
// in maxQuerySize. Known answers that do not fit are dropped, which only costs
// a redundant answer. Names that are not valid DNS names are skipped.
func buildQueries(qs []question, known []knownAnswer) [][]byte {
	var out [][]byte
	var batch []question
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if msg := packQuery(batch, known); msg != nil {
			out = append(out, msg)
		}
		batch = batch[:0]
	}
	size := 12
	for _, q := range qs {
		n := len(q.name) + 2 + 4
		if size+n > maxQuerySize/2 { // leave half of the packet for known answers
			flush()
			size = 12
		}
		batch = append(batch, q)
		size += n
	}
	flush()
	return out
}

// oneShotQueries packs each question into a query of its own, without
// known answers, for an ephemeral link (see session.send). Names that are
// not valid DNS names are skipped.
func oneShotQueries(qs []question) [][]byte {
	out := make([][]byte, 0, len(qs))
	for _, q := range qs {
		if msg := packQuery([]question{q}, nil); msg != nil {
			out = append(out, msg)
		}
	}
	return out
}

func packQuery(qs []question, known []knownAnswer) []byte {
	b := dnsmessage.NewBuilder(make([]byte, 0, 512), dnsmessage.Header{})
	if b.StartQuestions() != nil {
		return nil
	}
	asked := map[string]bool{}
	nq := 0
	for _, q := range qs {
		name, err := dnsmessage.NewName(q.name)
		if err != nil {
			continue
		}
		if b.Question(dnsmessage.Question{Name: name, Type: q.typ, Class: dnsmessage.ClassINET}) != nil {
			return nil
		}
		asked[q.name] = true
		nq++
	}
	if nq == 0 {
		return nil
	}
	if b.StartAnswers() != nil {
		return nil
	}
	size := 12
	for _, q := range qs {
		size += len(q.name) + 6
	}
	for _, k := range known {
		if !asked[k.name] {
			continue
		}
		n, err1 := dnsmessage.NewName(k.name)
		t, err2 := dnsmessage.NewName(k.ptr)
		if err1 != nil || err2 != nil {
			continue
		}
		if size += len(k.name) + len(k.ptr) + 14; size > maxQuerySize {
			break
		}
		h := dnsmessage.ResourceHeader{Name: n, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET, TTL: k.ttl}
		if b.PTRResource(h, dnsmessage.PTRResource{PTR: t}) != nil {
			break
		}
	}
	msg, err := b.Finish()
	if err != nil {
		return nil
	}
	return msg
}

// instanceLabel returns the instance part of a full instance name for
// service type typ ("My NAS._smb._tcp.local." and "_smb._tcp.local." give
// "My NAS"). It matches the suffix without splitting on dots because
// instance labels may contain dots (RFC 6763 section 4.1.1). ok is false when
// full is not an instance of typ.
func instanceLabel(full, typ string) (label string, ok bool) {
	suffix := "." + typ
	if len(full) <= len(suffix) || asciiLower(full[len(full)-len(suffix):]) != suffix {
		return "", false
	}
	label = full[:len(full)-len(suffix)]
	return label, label != "" && len(full) <= maxNameLen
}
