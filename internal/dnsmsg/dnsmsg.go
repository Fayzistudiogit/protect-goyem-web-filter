// Package dnsmsg is a small, dependency-free DNS wire-format helper.
// It only implements what the filter needs: reading the question,
// reading resource records (with name decompression), and building
// simple responses.
package dnsmsg

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
)

const (
	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	TypeCNAME uint16 = 5
	TypeSOA   uint16 = 6
	TypePTR   uint16 = 12
	TypeMX    uint16 = 15
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28
	TypeSRV   uint16 = 33
	TypeOPT   uint16 = 41
	TypeSVCB  uint16 = 64
	TypeHTTPS uint16 = 65
	TypeANY   uint16 = 255

	ClassINET uint16 = 1

	RcodeSuccess  = 0
	RcodeFormErr  = 1
	RcodeServFail = 2
	RcodeNXDomain = 3
	RcodeRefused  = 5
)

var (
	ErrShort   = errors.New("dns: message too short")
	ErrName    = errors.New("dns: bad name")
	ErrNoQuery = errors.New("dns: no question")
)

// Question is the first question of a DNS message.
type Question struct {
	ID     uint16
	Flags  uint16
	Name   string // lower-case, no trailing dot
	Type   uint16
	Class  uint16
	EndOff int // offset just past the question section
}

// RR is a decoded resource record. For CNAME records Target holds the
// decompressed target name; for A/AAAA records Addr holds the address.
type RR struct {
	Name   string
	Type   uint16
	Class  uint16
	TTL    uint32
	Data   []byte // raw rdata (may contain compression pointers for name types)
	Target string
	Addr   netip.Addr
}

// ParseQuestion reads the header and the first question.
func ParseQuestion(msg []byte) (Question, error) {
	var q Question
	if len(msg) < 12 {
		return q, ErrShort
	}
	q.ID = binary.BigEndian.Uint16(msg[0:2])
	q.Flags = binary.BigEndian.Uint16(msg[2:4])
	qd := binary.BigEndian.Uint16(msg[4:6])
	if qd < 1 {
		return q, ErrNoQuery
	}
	name, off, err := readName(msg, 12)
	if err != nil {
		return q, err
	}
	if off+4 > len(msg) {
		return q, ErrShort
	}
	q.Name = name
	q.Type = binary.BigEndian.Uint16(msg[off : off+2])
	q.Class = binary.BigEndian.Uint16(msg[off+2 : off+4])
	q.EndOff = off + 4
	return q, nil
}

// readName decodes a possibly-compressed domain name starting at off.
// It returns the lower-cased name without a trailing dot and the offset
// just past the name in the original position.
func readName(msg []byte, off int) (string, int, error) {
	var sb strings.Builder
	end := -1
	jumps := 0
	for {
		if off >= len(msg) {
			return "", 0, ErrShort
		}
		l := int(msg[off])
		switch l & 0xC0 {
		case 0x00:
			if l == 0 {
				if end < 0 {
					end = off + 1
				}
				return strings.ToLower(sb.String()), end, nil
			}
			if off+1+l > len(msg) {
				return "", 0, ErrShort
			}
			if sb.Len() > 0 {
				sb.WriteByte('.')
			}
			sb.Write(msg[off+1 : off+1+l])
			if sb.Len() > 255 {
				return "", 0, ErrName
			}
			off += 1 + l
		case 0xC0:
			if off+1 >= len(msg) {
				return "", 0, ErrShort
			}
			if end < 0 {
				end = off + 2
			}
			jumps++
			if jumps > 32 {
				return "", 0, ErrName
			}
			off = int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3FFF)
		default:
			return "", 0, ErrName
		}
	}
}

// Sections holds the parsed records of a response.
type Sections struct {
	Header    [12]byte
	Answers   []RR
	Authority []RR
}

// Rcode returns the response code from a message.
func Rcode(msg []byte) int {
	if len(msg) < 4 {
		return -1
	}
	return int(msg[3] & 0x0F)
}

// ParseRecords parses the answer and authority sections of a message.
func ParseRecords(msg []byte) (*Sections, error) {
	if len(msg) < 12 {
		return nil, ErrShort
	}
	s := &Sections{}
	copy(s.Header[:], msg[:12])
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	ns := int(binary.BigEndian.Uint16(msg[8:10]))
	off := 12
	for i := 0; i < qd; i++ {
		_, o, err := readName(msg, off)
		if err != nil {
			return nil, err
		}
		off = o + 4
		if off > len(msg) {
			return nil, ErrShort
		}
	}
	read := func(n int) ([]RR, error) {
		var out []RR
		for i := 0; i < n; i++ {
			name, o, err := readName(msg, off)
			if err != nil {
				return nil, err
			}
			if o+10 > len(msg) {
				return nil, ErrShort
			}
			rr := RR{Name: name}
			rr.Type = binary.BigEndian.Uint16(msg[o : o+2])
			rr.Class = binary.BigEndian.Uint16(msg[o+2 : o+4])
			rr.TTL = binary.BigEndian.Uint32(msg[o+4 : o+8])
			rdl := int(binary.BigEndian.Uint16(msg[o+8 : o+10]))
			start := o + 10
			if start+rdl > len(msg) {
				return nil, ErrShort
			}
			rr.Data = msg[start : start+rdl]
			switch rr.Type {
			case TypeA:
				if rdl == 4 {
					rr.Addr = netip.AddrFrom4([4]byte(rr.Data))
				}
			case TypeAAAA:
				if rdl == 16 {
					rr.Addr = netip.AddrFrom16([16]byte(rr.Data))
				}
			case TypeCNAME:
				t, _, err := readName(msg, start)
				if err != nil {
					return nil, err
				}
				rr.Target = t
			}
			out = append(out, rr)
			off = start + rdl
		}
		return out, nil
	}
	var err error
	if s.Answers, err = read(an); err != nil {
		return nil, err
	}
	if s.Authority, err = read(ns); err != nil {
		// Authority is best-effort.
		s.Authority = nil
	}
	return s, nil
}

// MinTTL returns the smallest TTL in the answer section (or the SOA
// minimum for negative answers), capped at max. Returns def when unknown.
func MinTTL(msg []byte, def, max uint32) uint32 {
	s, err := ParseRecords(msg)
	if err != nil {
		return def
	}
	min := uint32(0)
	found := false
	for _, rr := range s.Answers {
		if !found || rr.TTL < min {
			min, found = rr.TTL, true
		}
	}
	if !found {
		for _, rr := range s.Authority {
			if rr.Type == TypeSOA {
				min, found = rr.TTL, true
			}
		}
	}
	if !found {
		return def
	}
	if min > max {
		return max
	}
	return min
}

func appendName(b []byte, name string) []byte {
	name = strings.TrimSuffix(name, ".")
	if name != "" {
		for _, label := range strings.Split(name, ".") {
			if len(label) > 63 {
				label = label[:63]
			}
			b = append(b, byte(len(label)))
			b = append(b, label...)
		}
	}
	return append(b, 0)
}

// Answer is a record to place in a built response.
type Answer struct {
	Name   string
	Type   uint16
	TTL    uint32
	Addr   netip.Addr // for A / AAAA
	Target string     // for CNAME
}

// BuildResponse builds a response to query with the given rcode and answers.
// The question section is copied from the query.
func BuildResponse(query []byte, q Question, rcode int, answers []Answer) []byte {
	b := make([]byte, 0, q.EndOff+len(answers)*32+16)
	b = append(b, query[0:2]...) // ID
	flags := uint16(0x8000)      // QR
	flags |= q.Flags & 0x7800    // opcode
	flags |= q.Flags & 0x0100    // RD
	flags |= 0x0080              // RA
	flags |= uint16(rcode & 0x0F)
	b = binary.BigEndian.AppendUint16(b, flags)
	b = binary.BigEndian.AppendUint16(b, 1)
	b = binary.BigEndian.AppendUint16(b, uint16(len(answers)))
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = append(b, query[12:q.EndOff]...)
	for _, a := range answers {
		b = appendName(b, a.Name)
		b = binary.BigEndian.AppendUint16(b, a.Type)
		b = binary.BigEndian.AppendUint16(b, ClassINET)
		b = binary.BigEndian.AppendUint32(b, a.TTL)
		switch a.Type {
		case TypeA:
			v := a.Addr.As4()
			b = binary.BigEndian.AppendUint16(b, 4)
			b = append(b, v[:]...)
		case TypeAAAA:
			v := a.Addr.As16()
			b = binary.BigEndian.AppendUint16(b, 16)
			b = append(b, v[:]...)
		case TypeCNAME:
			rd := appendName(nil, a.Target)
			b = binary.BigEndian.AppendUint16(b, uint16(len(rd)))
			b = append(b, rd...)
		}
	}
	return b
}

// BuildQuery builds a standard recursive query for name/qtype.
func BuildQuery(id uint16, name string, qtype uint16) []byte {
	b := make([]byte, 0, 64)
	b = binary.BigEndian.AppendUint16(b, id)
	b = binary.BigEndian.AppendUint16(b, 0x0100) // RD
	b = binary.BigEndian.AppendUint16(b, 1)
	b = append(b, 0, 0, 0, 0, 0, 0)
	b = appendName(b, name)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, ClassINET)
	return b
}

// SetID returns a copy of msg with its ID replaced.
func SetID(msg []byte, id uint16) []byte {
	out := make([]byte, len(msg))
	copy(out, msg)
	if len(out) >= 2 {
		binary.BigEndian.PutUint16(out[0:2], id)
	}
	return out
}

// Truncated reports whether the TC bit is set.
func Truncated(msg []byte) bool {
	return len(msg) >= 3 && msg[2]&0x02 != 0
}

// MakeTruncated returns a header-and-question-only response with TC set,
// used when a UDP answer would exceed the client's size.
func MakeTruncated(query []byte, q Question) []byte {
	r := BuildResponse(query, q, RcodeSuccess, nil)
	r[2] |= 0x02
	return r
}

// ClientUDPSize returns the UDP payload size the client advertised with
// EDNS0, or 512 if it did not.
func ClientUDPSize(msg []byte, q Question) int {
	if len(msg) < 12 {
		return 512
	}
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	ns := int(binary.BigEndian.Uint16(msg[8:10]))
	ar := int(binary.BigEndian.Uint16(msg[10:12]))
	off := q.EndOff
	for i := 0; i < an+ns+ar; i++ {
		_, o, err := readName(msg, off)
		if err != nil || o+10 > len(msg) {
			return 512
		}
		typ := binary.BigEndian.Uint16(msg[o : o+2])
		class := binary.BigEndian.Uint16(msg[o+2 : o+4])
		rdl := int(binary.BigEndian.Uint16(msg[o+8 : o+10]))
		if typ == TypeOPT && i >= an+ns {
			if class < 512 {
				return 512
			}
			return int(class)
		}
		off = o + 10 + rdl
	}
	return 512
}

// CapTTL lowers every record TTL in msg (in place) to at most max, so that
// policy changes reach the operating system's DNS cache quickly.
func CapTTL(msg []byte, max uint32) {
	if len(msg) < 12 {
		return
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	n := int(binary.BigEndian.Uint16(msg[6:8])) + int(binary.BigEndian.Uint16(msg[8:10])) + int(binary.BigEndian.Uint16(msg[10:12]))
	off := 12
	for i := 0; i < qd; i++ {
		_, o, err := readName(msg, off)
		if err != nil || o+4 > len(msg) {
			return
		}
		off = o + 4
	}
	for i := 0; i < n; i++ {
		_, o, err := readName(msg, off)
		if err != nil || o+10 > len(msg) {
			return
		}
		typ := binary.BigEndian.Uint16(msg[o : o+2])
		if typ != TypeOPT && binary.BigEndian.Uint32(msg[o+4:o+8]) > max {
			binary.BigEndian.PutUint32(msg[o+4:o+8], max)
		}
		off = o + 10 + int(binary.BigEndian.Uint16(msg[o+8:o+10]))
	}
}
