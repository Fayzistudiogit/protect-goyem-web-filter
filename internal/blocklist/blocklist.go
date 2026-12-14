// Package blocklist stores large domain lists compactly: each domain is a
// 64-bit FNV-1a hash in a sorted slice, paired with a category bitmask.
// 1.2 million domains take about 14 MB.
package blocklist

import (
	"bufio"
	"compress/gzip"
	"io"
	"io/fs"
	"net/netip"
	"path"
	"sort"
	"strings"
)

func hash(s string) uint64 {
	const (
		offset = 14695981039346656037
		prime  = 1099511628211
	)
	h := uint64(offset)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime
	}
	return h
}

// Normalize lower-cases and validates a hostname. It returns "" when the
// input is not a usable domain (IP addresses, URLs with paths, etc).
func Normalize(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return ""
		}
	}
	if strings.Contains(s, "..") {
		return ""
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return ""
	}
	return s
}

// ParseList reads domains from text in any common format: plain domains,
// hosts files ("0.0.0.0 example.com"), wildcard ("*.example.com") and
// adblock-style ("||example.com^"). Comments start with # or !.
func ParseList(r io.Reader, fn func(domain string)) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '!' || line[0] == '[' {
			continue
		}
		if strings.HasPrefix(line, "||") {
			line = strings.TrimPrefix(line, "||")
			if i := strings.IndexAny(line, "^$/"); i >= 0 {
				line = line[:i]
			}
		} else if f := strings.Fields(line); len(f) >= 2 {
			// hosts format: IP then one or more names
			if _, err := netip.ParseAddr(f[0]); err == nil {
				for _, h := range f[1:] {
					if d := Normalize(h); d != "" && d != "localhost" && d != "0.0.0.0" {
						fn(d)
					}
				}
			}
			continue
		}
		// Bare TLDs (e.g. "xxx") only come from the built-in lists.
		if d := Normalize(line); d != "" && strings.Contains(d, ".") {
			fn(d)
		}
	}
}

// Set is an immutable domain -> category-mask lookup table.
type Set struct {
	hashes []uint64
	masks  []uint32
}

// Len returns the number of distinct domains.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.hashes)
}

func (s *Set) get(d string) uint32 {
	if s == nil || len(s.hashes) == 0 {
		return 0
	}
	h := hash(d)
	i := sort.Search(len(s.hashes), func(i int) bool { return s.hashes[i] >= h })
	if i < len(s.hashes) && s.hashes[i] == h {
		return s.masks[i]
	}
	return 0
}

// Match returns the OR of the masks of name and every parent domain,
// limited to the bits in enabled. It also returns the matching suffix.
func (s *Set) Match(name string, enabled uint32) (uint32, string) {
	if s == nil {
		return 0, ""
	}
	d := name
	for {
		if m := s.get(d) & enabled; m != 0 {
			return m, d
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			return 0, ""
		}
		d = d[i+1:]
	}
}

// Builder accumulates domains before freezing them into a Set.
type Builder struct {
	m map[uint64]uint32
}

func NewBuilder() *Builder { return &Builder{m: make(map[uint64]uint32, 1<<20)} }

// Add adds a (normalized) domain to category bit idx.
func (b *Builder) Add(domain string, idx int) {
	b.m[hash(domain)] |= 1 << uint(idx)
}

// Build freezes the builder.
func (b *Builder) Build() *Set {
	s := &Set{hashes: make([]uint64, 0, len(b.m)), masks: make([]uint32, len(b.m))}
	for h := range b.m {
		s.hashes = append(s.hashes, h)
	}
	sort.Slice(s.hashes, func(i, j int) bool { return s.hashes[i] < s.hashes[j] })
	for i, h := range s.hashes {
		s.masks[i] = b.m[h]
	}
	b.m = nil
	return s
}

// LoadFS loads every <category>.txt.gz in dir of fsys into b and returns
// per-category counts.
func (b *Builder) LoadFS(fsys fs.FS, dir string) (map[string]int, error) {
	counts := map[string]int{}
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return counts, err
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".txt.gz") {
			continue
		}
		cat := strings.TrimSuffix(name, ".txt.gz")
		idx, ok := CategoryIndex(cat)
		if !ok {
			continue
		}
		f, err := fsys.Open(path.Join(dir, name))
		if err != nil {
			return counts, err
		}
		zr, err := gzip.NewReader(f)
		if err != nil {
			f.Close()
			return counts, err
		}
		sc := bufio.NewScanner(zr)
		for sc.Scan() {
			if d := sc.Text(); d != "" {
				b.Add(d, idx)
				counts[cat]++
			}
		}
		zr.Close()
		f.Close()
	}
	return counts, nil
}

// AddDomains adds a list of domains to a category; TLD-only entries are kept.
func (b *Builder) AddDomains(domains []string, cat string) int {
	idx, ok := CategoryIndex(cat)
	if !ok {
		return 0
	}
	n := 0
	for _, d := range domains {
		if d = Normalize(d); d != "" {
			b.Add(d, idx)
			n++
		}
	}
	return n
}
