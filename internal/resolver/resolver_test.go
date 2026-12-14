package resolver

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"steadfast/assets"
	"steadfast/internal/blocklist"
	"steadfast/internal/config"
	"steadfast/internal/dnsmsg"
)

// fakeUp answers every A query with 1.2.3.4 and every AAAA with 2001:db8::1.
type fakeUp struct{ calls int }

func (f *fakeUp) Name() string { return "fake" }
func (f *fakeUp) Exchange(_ context.Context, q []byte) ([]byte, time.Time, error) {
	f.calls++
	qq, err := dnsmsg.ParseQuestion(q)
	if err != nil {
		return nil, time.Time{}, err
	}
	var ans []dnsmsg.Answer
	switch qq.Type {
	case dnsmsg.TypeA:
		ans = append(ans, dnsmsg.Answer{Name: qq.Name, Type: dnsmsg.TypeA, TTL: 120, Addr: netip.MustParseAddr("1.2.3.4")})
	case dnsmsg.TypeAAAA:
		ans = append(ans, dnsmsg.Answer{Name: qq.Name, Type: dnsmsg.TypeAAAA, TTL: 120, Addr: netip.MustParseAddr("2001:db8::1")})
	}
	return dnsmsg.BuildResponse(q, qq, 0, ans), time.Now().Add(48 * time.Hour), nil
}

var baseSet *blocklist.Set

func loadBase(t *testing.T) *blocklist.Set {
	if baseSet != nil {
		return baseSet
	}
	b := blocklist.NewBuilder()
	counts, err := b.LoadFS(assets.Lists, "lists")
	if err != nil {
		t.Fatal(err)
	}
	if counts["pornography"] < 100000 {
		t.Fatalf("pornography list too small: %d", counts["pornography"])
	}
	baseSet = b.Build()
	return baseSet
}

func newTestServer(t *testing.T, cfg *config.Config, clk Clock) (*Server, *fakeUp) {
	up := &fakeUp{}
	var gotTime time.Time
	pool := NewPool([]Upstream{up}, func(tm time.Time) { gotTime = tm })
	_ = gotTime
	s := NewServer(Compile(cfg), loadBase(t), pool, func() Clock { return clk }, "")
	return s, up
}

func ask(t *testing.T, s *Server, name string, qt uint16) *dnsmsg.Sections {
	t.Helper()
	q := dnsmsg.BuildQuery(0x1234, name, qt)
	r := s.Handle(context.Background(), q)
	if r == nil {
		t.Fatalf("%s: no response", name)
	}
	if r[0] != 0x12 || r[1] != 0x34 {
		t.Fatalf("%s: wrong ID", name)
	}
	sec, err := dnsmsg.ParseRecords(r)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return sec
}

func firstAddr(sec *dnsmsg.Sections) string {
	for _, a := range sec.Answers {
		if a.Addr.IsValid() {
			return a.Addr.String()
		}
	}
	return ""
}

func TestDecisions(t *testing.T) {
	cfg := config.Default()
	cfg.BlockDomains = []string{"distracting.example"}
	cfg.AllowDomains = []string{"tumblr.com"}
	cfg.Clean()
	s, _ := newTestServer(t, cfg, Clock{Now: time.Date(2026, 12, 14, 12, 0, 0, 0, time.Local)})

	cases := []struct {
		name   string
		action Action
	}{
		{"pornhub.com", Block},
		{"www.pornhub.com", Block},
		{"cdn.xvideos.com", Block},
		{"anything.xxx", Block},
		{"my-new-porn-site.net", Block}, // keyword
		{"www-xvideos-com.translate.goog", Block},
		{"dns.google", Block},
		{"mozilla.cloudflare-dns.com", Block},
		{"nordvpn.com", Block},
		{"use-application-dns.net", NXDomain},
		{"www.google.com", Rewrite},
		{"google.co.uk", Rewrite},
		{"www.bing.com", Rewrite},
		{"www.youtube.com", Rewrite},
		{"duckduckgo.com", Rewrite},
		{"search.brave.com", Block},
		{"distracting.example", Block},
		{"sub.distracting.example", Block},
		{"tumblr.com", Allow}, // allow list beats category
		{"wikipedia.org", Allow},
		{"github.com", Allow},
		{"essex.ac.uk", Allow},
		{"mail.google.com", Allow},
		{"docs.microsoft.com", Allow},
	}
	for _, c := range cases {
		d := s.Decide(c.name)
		if d.Action != c.action {
			t.Errorf("%s: got %v (%s/%s), want %v", c.name, d.Action, d.Reason, d.Category, c.action)
		}
	}
}

func TestAnswers(t *testing.T) {
	cfg := config.Default()
	s, up := newTestServer(t, cfg, Clock{Now: time.Now()})

	if a := firstAddr(ask(t, s, "pornhub.com", dnsmsg.TypeA)); a != "0.0.0.0" {
		t.Errorf("blocked A = %q", a)
	}
	if a := firstAddr(ask(t, s, "pornhub.com", dnsmsg.TypeAAAA)); a != "::" {
		t.Errorf("blocked AAAA = %q", a)
	}
	if sec := ask(t, s, "pornhub.com", dnsmsg.TypeHTTPS); len(sec.Answers) != 0 {
		t.Errorf("blocked HTTPS should be empty")
	}
	if a := firstAddr(ask(t, s, "example.org", dnsmsg.TypeA)); a != "1.2.3.4" {
		t.Errorf("allowed A = %q", a)
	}
	calls := up.calls
	ask(t, s, "example.org", dnsmsg.TypeA)
	if up.calls != calls {
		t.Errorf("second lookup should be cached")
	}
	sec := ask(t, s, "www.google.com", dnsmsg.TypeA)
	if len(sec.Answers) < 2 || sec.Answers[0].Type != dnsmsg.TypeCNAME || sec.Answers[0].Target != "forcesafesearch.google.com" {
		t.Fatalf("SafeSearch rewrite wrong: %+v", sec.Answers)
	}
	if sec.Answers[1].Name != "forcesafesearch.google.com" || !sec.Answers[1].Addr.IsValid() {
		t.Errorf("SafeSearch address missing: %+v", sec.Answers[1])
	}
	if sec := ask(t, s, "www.google.com", dnsmsg.TypeHTTPS); len(sec.Answers) != 0 {
		t.Errorf("SafeSearch HTTPS record should be empty")
	}
	st := s.Stats()
	if st.Blocked < 3 || st.Rewritten < 1 {
		t.Errorf("stats %+v", st)
	}
	if len(s.Recent(10)) == 0 {
		t.Errorf("no log events")
	}
}

func TestPauseFocusSchedule(t *testing.T) {
	cfg := config.Default()
	noon := time.Date(2026, 12, 14, 12, 0, 0, 0, time.Local) // Monday
	night := time.Date(2026, 12, 14, 23, 30, 0, 0, time.Local)

	s, _ := newTestServer(t, cfg, Clock{Paused: true, Now: noon})
	if d := s.Decide("pornhub.com"); d.Action != Allow {
		t.Errorf("paused should allow")
	}
	if d := s.Decide("use-application-dns.net"); d.Action != NXDomain {
		t.Errorf("canary must stay NXDOMAIN when paused")
	}

	s, _ = newTestServer(t, cfg, Clock{Focus: true, Now: noon})
	for _, n := range []string{"facebook.com", "www.instagram.com", "youtube.com", "reddit.com"} {
		if d := s.Decide(n); d.Action != Block {
			t.Errorf("focus: %s got %v", n, d.Action)
		}
	}

	cfg.Schedule.Enabled = true
	for d := 0; d < 7; d++ {
		cfg.Schedule.Days[d] = []config.Window{{Start: "07:00", End: "22:00"}}
	}
	s, _ = newTestServer(t, cfg, Clock{Now: night})
	if d := s.Decide("wikipedia.org"); d.Action != Block || d.Reason != "Outside allowed hours" {
		t.Errorf("schedule should block at night, got %+v", d)
	}
	if d := s.Decide("www.msftconnecttest.com"); d.Action != Allow {
		t.Errorf("essential should pass at night")
	}
	s, _ = newTestServer(t, cfg, Clock{Now: noon})
	if d := s.Decide("wikipedia.org"); d.Action != Allow {
		t.Errorf("schedule should allow at noon")
	}
}

func TestUDPSize(t *testing.T) {
	q := dnsmsg.BuildQuery(1, "example.com", dnsmsg.TypeA)
	pq, _ := dnsmsg.ParseQuestion(q)
	if n := dnsmsg.ClientUDPSize(q, pq); n != 512 {
		t.Errorf("no EDNS => 512, got %d", n)
	}
	// add OPT with 1232
	q[11] = 1
	q = append(q, 0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0)
	if n := dnsmsg.ClientUDPSize(q, pq); n != 1232 {
		t.Errorf("EDNS 1232, got %d", n)
	}
}
