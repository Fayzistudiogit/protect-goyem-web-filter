package resolver

import (
	"regexp"
	"strings"
	"time"

	"steadfast/internal/blocklist"
	"steadfast/internal/config"
)

// Action is what to do with a query.
type Action int

const (
	Allow Action = iota
	Block
	NXDomain
	Rewrite
)

// Decision is the outcome for one name.
type Decision struct {
	Action   Action
	Target   string // for Rewrite
	Reason   string
	Category string
	Match    string
}

// domainSet matches a name or any of its parent domains.
type domainSet map[string]struct{}

func newDomainSet(lists ...[]string) domainSet {
	s := domainSet{}
	for _, l := range lists {
		for _, d := range l {
			if d = strings.TrimSpace(strings.ToLower(d)); d != "" {
				s[d] = struct{}{}
			}
		}
	}
	return s
}

func (s domainSet) match(name string) (string, bool) {
	for d := name; ; {
		if _, ok := s[d]; ok {
			return d, true
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			return "", false
		}
		d = d[i+1:]
	}
}

// Policy is an immutable compiled view of the config.
type Policy struct {
	Cfg         *config.Config
	enabled     uint32
	focusMask   uint32
	block       domainSet
	allow       domainSet
	focus       domainSet
	bypass      domainSet
	vpn         domainSet
	canary      domainSet
	unsafe      domainSet
	essential   domainSet
	keywords    []string
	schedule    [7][1440]bool
	youtubeHost string
}

// Essential names stay reachable outside allowed hours and in focus mode.
var essentialDomains = []string{
	"msftconnecttest.com", "msftncsi.com", "time.windows.com", "windowsupdate.com",
	"update.microsoft.com", "delivery.mp.microsoft.com", "login.live.com", "login.microsoftonline.com",
	"raw.githubusercontent.com", "ocsp.digicert.com", "crl.microsoft.com", "ctldl.windowsupdate.com",
}

// Compile builds a Policy from a config.
func Compile(c *config.Config) *Policy {
	p := &Policy{
		Cfg:       c,
		enabled:   blocklist.Mask(c.Categories),
		focusMask: blocklist.Mask(c.FocusCategories),
		block:     newDomainSet(c.BlockDomains),
		allow:     newDomainSet(c.AllowDomains),
		focus:     newDomainSet(c.FocusDomains),
		bypass:    newDomainSet(blocklist.BypassResolvers),
		vpn:       newDomainSet(blocklist.VPNDomains),
		canary:    newDomainSet(blocklist.Canary),
		unsafe:    newDomainSet(blocklist.UnsafeSearchEngines),
		essential: newDomainSet(essentialDomains),
		keywords:  append([]string(nil), c.HostKeywords...),
		schedule:  c.Schedule.Minutes(),
	}
	switch c.YouTube {
	case "strict":
		p.youtubeHost = "restrict.youtube.com"
	case "moderate":
		p.youtubeHost = "restrictmoderate.youtube.com"
	}
	return p
}

var (
	googleRe = regexp.MustCompile(`^(www\.|images\.)?google\.([a-z]{2,3}|com?\.[a-z]{2})$`)
	yandexRe = regexp.MustCompile(`^(www\.)?yandex\.(ru|com|ua|by|kz|uz|com\.tr|fr|eu)$`)
	youtube  = map[string]bool{
		"youtube.com": true, "www.youtube.com": true, "m.youtube.com": true,
		"youtubei.googleapis.com": true, "youtube.googleapis.com": true,
		"www.youtube-nocookie.com": true, "youtube-nocookie.com": true, "music.youtube.com": true,
	}
	bing = map[string]bool{"bing.com": true, "www.bing.com": true, "cn.bing.com": true}
	ddg  = map[string]bool{
		"duckduckgo.com": true, "www.duckduckgo.com": true, "start.duckduckgo.com": true,
		"html.duckduckgo.com": true, "lite.duckduckgo.com": true, "links.duckduckgo.com": true,
	}
)

// safeSearchTarget returns the forced-SafeSearch host for name, if any.
func (p *Policy) safeSearchTarget(name string) string {
	if p.Cfg.SafeSearch {
		switch {
		case googleRe.MatchString(name):
			return "forcesafesearch.google.com"
		case bing[name]:
			return "strict.bing.com"
		case ddg[name]:
			return "safe.duckduckgo.com"
		case yandexRe.MatchString(name):
			return "familysearch.yandex.ru"
		case name == "pixabay.com" || name == "www.pixabay.com":
			return "safesearch.pixabay.com"
		}
	}
	if p.youtubeHost != "" && youtube[name] {
		return p.youtubeHost
	}
	return ""
}

// Lists bundles the big category lists.
type Lists struct {
	Base  *blocklist.Set
	Extra *blocklist.Set
}

func (l Lists) match(name string, mask uint32) (uint32, string) {
	if m, d := l.Base.Match(name, mask); m != 0 {
		return m, d
	}
	return l.Extra.Match(name, mask)
}

// Clock state the policy depends on.
type Clock struct {
	Paused bool
	Focus  bool
	Now    time.Time // local time used for the schedule
}

// decodeTranslate turns "www-example-com.translate.goog" into "www.example.com".
func decodeTranslate(name string) string {
	const sfx = ".translate.goog"
	if !strings.HasSuffix(name, sfx) {
		return ""
	}
	label := strings.TrimSuffix(name, sfx)
	if strings.Contains(label, ".") {
		label = label[strings.LastIndexByte(label, '.')+1:]
	}
	label = strings.ReplaceAll(label, "--", "\x00")
	label = strings.ReplaceAll(label, "-", ".")
	return strings.ReplaceAll(label, "\x00", "-")
}

// Decide applies the policy to one name.
func (p *Policy) Decide(name string, lists Lists, clk Clock) Decision {
	if d, ok := p.canary.match(name); ok {
		return Decision{Action: NXDomain, Reason: "Bypass signal", Match: d}
	}
	if clk.Paused {
		return Decision{Action: Allow, Reason: "paused"}
	}
	if d, ok := p.block.match(name); ok {
		return Decision{Action: Block, Reason: "Your block list", Match: d}
	}
	_, essential := p.essential.match(name)
	_, allowed := p.allow.match(name)

	if p.Cfg.Schedule.Enabled && !essential && !allowed {
		wd, min := int(clk.Now.Weekday()), clk.Now.Hour()*60+clk.Now.Minute()
		if !p.schedule[wd][min] {
			return Decision{Action: Block, Reason: "Outside allowed hours"}
		}
	}
	if clk.Focus && !essential {
		if d, ok := p.focus.match(name); ok {
			return Decision{Action: Block, Reason: "Focus mode", Match: d}
		}
		if m, d := lists.match(name, p.focusMask); m != 0 {
			return Decision{Action: Block, Reason: "Focus mode", Category: blocklist.FirstCategory(m), Match: d}
		}
	}
	if t := p.safeSearchTarget(name); t != "" {
		return Decision{Action: Rewrite, Target: t, Reason: "SafeSearch"}
	}
	if d, ok := p.bypass.match(name); ok {
		return Decision{Action: Block, Reason: "Encrypted DNS bypass", Category: "proxy-avoidance", Match: d}
	}
	if p.Cfg.BlockVPN {
		if d, ok := p.vpn.match(name); ok {
			return Decision{Action: Block, Reason: "VPN / anonymizer", Category: "proxy-avoidance", Match: d}
		}
	}
	if allowed {
		return Decision{Action: Allow, Reason: "Your allow list"}
	}
	if p.Cfg.BlockUnsafeSearchEngines {
		if d, ok := p.unsafe.match(name); ok {
			return Decision{Action: Block, Reason: "Search engine without SafeSearch", Category: "open-image-search", Match: d}
		}
	}
	check := []string{name}
	if t := decodeTranslate(name); t != "" {
		check = append(check, t)
	}
	for _, n := range check {
		if m, d := lists.match(n, p.enabled); m != 0 {
			return Decision{Action: Block, Reason: "Category", Category: blocklist.FirstCategory(m), Match: d}
		}
		for _, kw := range p.keywords {
			if strings.Contains(n, kw) {
				return Decision{Action: Block, Reason: "Keyword", Category: "keyword", Match: kw}
			}
		}
	}
	return Decision{Action: Allow}
}
