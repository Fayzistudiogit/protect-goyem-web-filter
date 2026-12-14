package resolver

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"steadfast/internal/blocklist"
	"steadfast/internal/dnsmsg"
)

const (
	blockTTL = 20
	maxTTL   = 300
)

// Event is one blocked lookup.
type Event struct {
	Time     time.Time `json:"time"`
	Domain   string    `json:"domain"`
	Reason   string    `json:"reason"`
	Category string    `json:"category,omitempty"`
	Match    string    `json:"match,omitempty"`
}

// Stats are counters since the service started.
type Stats struct {
	Queries    uint64            `json:"queries"`
	Blocked    uint64            `json:"blocked"`
	Rewritten  uint64            `json:"rewritten"`
	Errors     uint64            `json:"errors"`
	ByCategory map[string]uint64 `json:"byCategory"`
	Upstream   string            `json:"upstream"`
	Domains    int               `json:"domains"`
	Extra      int               `json:"extraDomains"`
	Listening  []string          `json:"listening"`
	StartedAt  time.Time         `json:"startedAt"`
}

// ClockFunc returns the current pause/focus/time state.
type ClockFunc func() Clock

// Server is the filtering DNS server.
type Server struct {
	policy atomic.Pointer[Policy]
	base   atomic.Pointer[blocklist.Set]
	extra  atomic.Pointer[blocklist.Set]
	pool   *Pool
	clock  ClockFunc
	cache  *cache

	queries, blocked, rewritten, errs atomic.Uint64
	catMu                             sync.Mutex
	byCat                             map[string]uint64

	logMu   sync.Mutex
	ring    []Event
	ringPos int
	logFile string
	logOn   atomic.Bool

	listening []string
	started   time.Time
}

func NewServer(p *Policy, base *blocklist.Set, pool *Pool, clock ClockFunc, logFile string) *Server {
	s := &Server{pool: pool, clock: clock, cache: newCache(20000), byCat: map[string]uint64{},
		ring: make([]Event, 0, 2000), logFile: logFile, started: time.Now()}
	s.policy.Store(p)
	s.base.Store(base)
	s.logOn.Store(p.Cfg.LogBlocked)
	return s
}

// SetPolicy swaps in a new compiled policy.
func (s *Server) SetPolicy(p *Policy) {
	s.policy.Store(p)
	s.logOn.Store(p.Cfg.LogBlocked)
}

// SetExtra swaps in the downloaded lists.
func (s *Server) SetExtra(x *blocklist.Set) { s.extra.Store(x) }

// Decide exposes the decision for a name (used by the dashboard "test a site").
func (s *Server) Decide(name string) Decision {
	return s.policy.Load().Decide(name, Lists{s.base.Load(), s.extra.Load()}, s.clock())
}

// Stats returns a snapshot of the counters.
func (s *Server) Stats() Stats {
	s.catMu.Lock()
	bc := make(map[string]uint64, len(s.byCat))
	for k, v := range s.byCat {
		bc[k] = v
	}
	s.catMu.Unlock()
	return Stats{
		Queries: s.queries.Load(), Blocked: s.blocked.Load(), Rewritten: s.rewritten.Load(),
		Errors: s.errs.Load(), ByCategory: bc, Upstream: s.pool.Active(),
		Domains: s.base.Load().Len(), Extra: s.extra.Load().Len(), Listening: s.listening, StartedAt: s.started,
	}
}

// Recent returns up to n recent blocked events, newest first.
func (s *Server) Recent(n int) []Event {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	out := make([]Event, 0, n)
	l := len(s.ring)
	for i := 0; i < l && len(out) < n; i++ {
		idx := (s.ringPos - 1 - i + l) % l
		out = append(out, s.ring[idx])
	}
	return out
}

// FlushCache drops cached answers (after a policy change).
func (s *Server) FlushCache() { s.cache.flush() }

func (s *Server) record(ev Event) {
	s.blocked.Add(1)
	key := ev.Category
	if key == "" {
		key = ev.Reason
	}
	s.catMu.Lock()
	s.byCat[key]++
	s.catMu.Unlock()
	if !s.logOn.Load() {
		return
	}
	s.logMu.Lock()
	// collapse bursts of the same domain
	if l := len(s.ring); l > 0 {
		prev := s.ring[(s.ringPos-1+l)%l]
		if prev.Domain == ev.Domain && ev.Time.Sub(prev.Time) < 10*time.Second {
			s.logMu.Unlock()
			return
		}
	}
	if len(s.ring) < cap(s.ring) {
		s.ring = append(s.ring, ev)
		s.ringPos = len(s.ring) % cap(s.ring)
	} else {
		s.ring[s.ringPos] = ev
		s.ringPos = (s.ringPos + 1) % len(s.ring)
	}
	s.logMu.Unlock()
	if s.logFile != "" {
		appendLog(s.logFile, ev)
	}
}

var logWriteMu sync.Mutex

func appendLog(path string, ev Event) {
	logWriteMu.Lock()
	defer logWriteMu.Unlock()
	if fi, err := os.Stat(path); err == nil && fi.Size() > 5<<20 {
		os.Remove(path + ".1")
		os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	b, _ := json.Marshal(ev)
	f.Write(append(b, '\n'))
}

// Handle answers one raw query.
func (s *Server) Handle(ctx context.Context, query []byte) []byte {
	q, err := dnsmsg.ParseQuestion(query)
	if err != nil {
		if len(query) >= 12 {
			return formErr(query)
		}
		return nil
	}
	s.queries.Add(1)
	clk := s.clock()
	pol := s.policy.Load()
	d := pol.Decide(q.Name, Lists{s.base.Load(), s.extra.Load()}, clk)

	switch d.Action {
	case NXDomain:
		return dnsmsg.BuildResponse(query, q, dnsmsg.RcodeNXDomain, nil)
	case Block:
		s.record(Event{Time: time.Now(), Domain: q.Name, Reason: d.Reason, Category: d.Category, Match: d.Match})
		return blockedAnswer(query, q)
	case Rewrite:
		s.rewritten.Add(1)
		return s.rewrite(ctx, query, q, d.Target)
	}
	return s.forward(ctx, query, q)
}

func formErr(query []byte) []byte {
	r := make([]byte, 12)
	copy(r, query[:2])
	r[2] = 0x80
	r[3] = dnsmsg.RcodeFormErr
	return r
}

func blockedAnswer(query []byte, q dnsmsg.Question) []byte {
	switch q.Type {
	case dnsmsg.TypeA:
		return dnsmsg.BuildResponse(query, q, 0, []dnsmsg.Answer{{Name: q.Name, Type: dnsmsg.TypeA, TTL: blockTTL, Addr: netip.IPv4Unspecified()}})
	case dnsmsg.TypeAAAA:
		return dnsmsg.BuildResponse(query, q, 0, []dnsmsg.Answer{{Name: q.Name, Type: dnsmsg.TypeAAAA, TTL: blockTTL, Addr: netip.IPv6Unspecified()}})
	}
	return dnsmsg.BuildResponse(query, q, 0, nil) // NODATA
}

func (s *Server) forward(ctx context.Context, query []byte, q dnsmsg.Question) []byte {
	key := cacheKey(q)
	if r := s.cache.get(key); r != nil {
		return dnsmsg.SetID(r, q.ID)
	}
	resp, err := s.pool.Exchange(ctx, query)
	if err != nil {
		s.errs.Add(1)
		return dnsmsg.BuildResponse(query, q, dnsmsg.RcodeServFail, nil)
	}
	dnsmsg.CapTTL(resp, maxTTL)
	if rc := dnsmsg.Rcode(resp); rc == dnsmsg.RcodeSuccess || rc == dnsmsg.RcodeNXDomain {
		ttl := dnsmsg.MinTTL(resp, 60, maxTTL)
		if ttl < 5 {
			ttl = 5
		}
		s.cache.put(key, resp, time.Duration(ttl)*time.Second)
	}
	return dnsmsg.SetID(resp, q.ID)
}

// rewrite answers name with a CNAME to target plus target's addresses.
func (s *Server) rewrite(ctx context.Context, query []byte, q dnsmsg.Question, target string) []byte {
	if q.Type != dnsmsg.TypeA && q.Type != dnsmsg.TypeAAAA {
		// No HTTPS/SVCB records for these hosts: browsers then use the A record.
		return dnsmsg.BuildResponse(query, q, 0, nil)
	}
	key := "rw|" + cacheKey(q) + "|" + target
	if r := s.cache.get(key); r != nil {
		return dnsmsg.SetID(r, q.ID)
	}
	sub := dnsmsg.BuildQuery(q.ID, target, q.Type)
	resp, err := s.pool.Exchange(ctx, sub)
	if err != nil {
		s.errs.Add(1)
		return dnsmsg.BuildResponse(query, q, dnsmsg.RcodeServFail, nil)
	}
	sec, err := dnsmsg.ParseRecords(resp)
	if err != nil {
		return dnsmsg.BuildResponse(query, q, dnsmsg.RcodeServFail, nil)
	}
	ans := []dnsmsg.Answer{{Name: q.Name, Type: dnsmsg.TypeCNAME, TTL: 300, Target: target}}
	for _, rr := range sec.Answers {
		switch rr.Type {
		case dnsmsg.TypeA, dnsmsg.TypeAAAA:
			ans = append(ans, dnsmsg.Answer{Name: rr.Name, Type: rr.Type, TTL: min(rr.TTL, maxTTL), Addr: rr.Addr})
		case dnsmsg.TypeCNAME:
			ans = append(ans, dnsmsg.Answer{Name: rr.Name, Type: rr.Type, TTL: min(rr.TTL, maxTTL), Target: rr.Target})
		}
	}
	out := dnsmsg.BuildResponse(query, q, dnsmsg.Rcode(resp), ans)
	s.cache.put(key, out, 300*time.Second)
	return out
}

// ---------- listeners ----------

// ListenAndServe starts UDP and TCP listeners on each address. It returns
// once at least one listener is up; listeners that fail are retried.
func (s *Server) ListenAndServe(ctx context.Context, addrs []string) error {
	var up []string
	var firstErr error
	for _, a := range addrs {
		pc, err := net.ListenPacket("udp", a)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			log.Printf("dns: udp %s: %v", a, err)
			continue
		}
		go s.serveUDP(ctx, pc)
		up = append(up, "udp "+a)
		if ln, err := net.Listen("tcp", a); err == nil {
			go s.serveTCP(ctx, ln)
			up = append(up, "tcp "+a)
		} else {
			log.Printf("dns: tcp %s: %v", a, err)
		}
	}
	s.listening = up
	if len(up) == 0 {
		return firstErr
	}
	return nil
}

func (s *Server) serveUDP(ctx context.Context, pc net.PacketConn) {
	go func() { <-ctx.Done(); pc.Close() }()
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		q := append([]byte(nil), buf[:n]...)
		go func() {
			resp := s.Handle(ctx, q)
			if resp == nil {
				return
			}
			if pq, err := dnsmsg.ParseQuestion(q); err == nil && len(resp) > dnsmsg.ClientUDPSize(q, pq) {
				resp = dnsmsg.MakeTruncated(q, pq)
			}
			pc.WriteTo(resp, addr)
		}()
	}
}

func (s *Server) serveTCP(ctx context.Context, ln net.Listener) {
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go func() {
			defer c.Close()
			r := bufio.NewReader(c)
			for {
				c.SetDeadline(time.Now().Add(10 * time.Second))
				var l [2]byte
				if _, err := io.ReadFull(r, l[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(r, q); err != nil {
					return
				}
				resp := s.Handle(ctx, q)
				if resp == nil {
					return
				}
				out := binary.BigEndian.AppendUint16(nil, uint16(len(resp)))
				if _, err := c.Write(append(out, resp...)); err != nil {
					return
				}
			}
		}()
	}
}

// ---------- cache ----------

type cacheEntry struct {
	msg []byte
	exp time.Time
}

type cache struct {
	mu  sync.Mutex
	m   map[string]cacheEntry
	max int
}

func newCache(max int) *cache { return &cache{m: map[string]cacheEntry{}, max: max} }

func cacheKey(q dnsmsg.Question) string {
	return q.Name + "|" + itoa(int(q.Type)) + "|" + itoa(int(q.Class))
}

func itoa(i int) string {
	var b [8]byte
	n := len(b)
	if i == 0 {
		return "0"
	}
	for i > 0 && n > 0 {
		n--
		b[n] = byte('0' + i%10)
		i /= 10
	}
	return string(b[n:])
}

func (c *cache) get(k string) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[k]
	if !ok {
		return nil
	}
	if time.Now().After(e.exp) {
		delete(c.m, k)
		return nil
	}
	return e.msg
}

func (c *cache) put(k string, msg []byte, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= c.max {
		now := time.Now()
		for key, e := range c.m {
			if now.After(e.exp) || len(c.m) >= c.max*3/4 {
				delete(c.m, key)
			}
		}
	}
	c.m[k] = cacheEntry{msg: msg, exp: time.Now().Add(ttl)}
}

func (c *cache) flush() {
	c.mu.Lock()
	c.m = map[string]cacheEntry{}
	c.mu.Unlock()
}
