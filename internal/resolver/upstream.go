package resolver

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"steadfast/internal/dnsmsg"
)

// Upstream answers raw DNS queries.
type Upstream interface {
	Name() string
	Exchange(ctx context.Context, q []byte) (resp []byte, serverTime time.Time, err error)
}

// FamilyResolvers are the plain-DNS family-safe resolvers. The firewall lets
// port 53 traffic reach only these (and loopback), because they filter adult
// content themselves.
var FamilyResolvers = []string{
	"1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003", // Cloudflare for Families
	"185.228.168.10", "185.228.169.11", "2a0d:2a00:1::1", "2a0d:2a00:2::1", // CleanBrowsing Adult
	"208.67.222.123", "208.67.220.123", // OpenDNS FamilyShield
}

// DefaultUpstreams is the resolution chain: encrypted family filters first,
// then plain family filters (which also work behind hotel/airport login pages).
func DefaultUpstreams() []Upstream {
	return []Upstream{
		NewDoH("Cloudflare Family (DoH)", "family.cloudflare-dns.com", "/dns-query",
			[]string{"1.1.1.3", "1.0.0.3", "2606:4700:4700::1113", "2606:4700:4700::1003"}),
		NewDoH("CleanBrowsing Adult (DoH)", "doh.cleanbrowsing.org", "/doh/adult-filter/",
			[]string{"185.228.168.10", "185.228.169.11"}),
		NewUDP("Cloudflare Family (DNS)", []string{"1.1.1.3", "1.0.0.3"}),
		NewUDP("CleanBrowsing Adult (DNS)", []string{"185.228.168.10", "185.228.169.11"}),
		NewUDP("OpenDNS FamilyShield (DNS)", []string{"208.67.222.123", "208.67.220.123"}),
	}
}

// ---------- DNS over HTTPS ----------

type DoH struct {
	name   string
	url    string
	client *http.Client
	next   atomic.Uint32
}

// NewDoH creates a DoH upstream that connects to fixed IPs (no bootstrap
// lookup, no system proxy) and verifies the TLS certificate for host.
func NewDoH(name, host, path string, ips []string) *DoH {
	d := &DoH{name: name, url: "https://" + host + path}
	dialer := &net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy: nil, // never use a proxy someone set on the system
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var last error
			start := int(d.next.Add(1))
			for i := range ips {
				ip := ips[(start+i)%len(ips)]
				c, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
				if err == nil {
					return c, nil
				}
				last = err
			}
			return nil, last
		},
		TLSClientConfig:     &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        8,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 4 * time.Second,
	}
	d.client = &http.Client{Transport: tr, Timeout: 5 * time.Second}
	return d
}

func (d *DoH) Name() string { return d.name }

func (d *DoH) Exchange(ctx context.Context, q []byte) ([]byte, time.Time, error) {
	body := dnsmsg.SetID(q, 0)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.url, bytes.NewReader(body))
	if err != nil {
		return nil, time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, time.Time{}, fmt.Errorf("%s: HTTP %d", d.name, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, time.Time{}, err
	}
	if len(b) < 12 {
		return nil, time.Time{}, errors.New("short DoH answer")
	}
	st, _ := http.ParseTime(resp.Header.Get("Date"))
	return b, st, nil
}

// ---------- plain DNS ----------

type UDP struct {
	name string
	ips  []string
	next atomic.Uint32
}

func NewUDP(name string, ips []string) *UDP { return &UDP{name: name, ips: ips} }

func (u *UDP) Name() string { return u.name }

func (u *UDP) Exchange(ctx context.Context, q []byte) ([]byte, time.Time, error) {
	ip := u.ips[int(u.next.Add(1))%len(u.ips)]
	addr := net.JoinHostPort(ip, "53")
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer c.Close()
	dl := time.Now().Add(2500 * time.Millisecond)
	if t, ok := ctx.Deadline(); ok && t.Before(dl) {
		dl = t
	}
	c.SetDeadline(dl)
	if _, err := c.Write(q); err != nil {
		return nil, time.Time{}, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, time.Time{}, err
		}
		if n >= 2 && n >= 12 && buf[0] == q[0] && buf[1] == q[1] {
			resp := append([]byte(nil), buf[:n]...)
			if dnsmsg.Truncated(resp) {
				return tcpExchange(ctx, addr, q)
			}
			return resp, time.Time{}, nil
		}
	}
}

func tcpExchange(ctx context.Context, addr string, q []byte) ([]byte, time.Time, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	b := binary.BigEndian.AppendUint16(nil, uint16(len(q)))
	if _, err := c.Write(append(b, q...)); err != nil {
		return nil, time.Time{}, err
	}
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, time.Time{}, err
	}
	resp := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(c, resp); err != nil {
		return nil, time.Time{}, err
	}
	return resp, time.Time{}, nil
}

// ---------- pool ----------

// Pool tries upstreams in order, skipping ones that recently failed.
type Pool struct {
	ups       []Upstream
	mu        sync.Mutex
	failUntil []time.Time
	lastOK    atomic.Value // string
	onTime    func(time.Time)
}

func NewPool(ups []Upstream, onServerTime func(time.Time)) *Pool {
	return &Pool{ups: ups, failUntil: make([]time.Time, len(ups)), onTime: onServerTime}
}

// Active returns the name of the upstream that last answered.
func (p *Pool) Active() string {
	if v, ok := p.lastOK.Load().(string); ok {
		return v
	}
	return ""
}

func (p *Pool) Exchange(ctx context.Context, q []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	now := time.Now()
	p.mu.Lock()
	order := make([]int, 0, len(p.ups))
	var cooling []int
	for i := range p.ups {
		if now.Before(p.failUntil[i]) {
			cooling = append(cooling, i)
		} else {
			order = append(order, i)
		}
	}
	p.mu.Unlock()
	order = append(order, cooling...)
	var last error
	for _, i := range order {
		if ctx.Err() != nil {
			break
		}
		uctx, ucancel := context.WithTimeout(ctx, 3*time.Second)
		resp, st, err := p.ups[i].Exchange(uctx, q)
		ucancel()
		if err == nil {
			if rc := dnsmsg.Rcode(resp); rc == dnsmsg.RcodeServFail || rc == dnsmsg.RcodeRefused {
				err = fmt.Errorf("%s: rcode %d", p.ups[i].Name(), rc)
			}
		}
		if err != nil {
			last = err
			p.mu.Lock()
			p.failUntil[i] = time.Now().Add(30 * time.Second)
			p.mu.Unlock()
			continue
		}
		p.lastOK.Store(p.ups[i].Name())
		if !st.IsZero() && p.onTime != nil {
			p.onTime(st)
		}
		return resp, nil
	}
	if last == nil {
		last = errors.New("no upstream available")
	}
	return nil, last
}
