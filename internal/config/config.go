// Package config holds the filter settings and the "ratchet" rule:
// any change that makes protection stricter is always allowed, while any
// change that loosens it needs the filter to be unlocked first.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"steadfast/internal/blocklist"
)

// Window is an allowed time range within a day, "HH:MM"-"HH:MM".
type Window struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

// Schedule restricts internet access to allowed windows.
type Schedule struct {
	Enabled bool        `json:"enabled"`
	Days    [7][]Window `json:"days"` // 0 = Sunday
}

// ListSource is an extra blocklist downloaded and refreshed automatically.
type ListSource struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	Category string `json:"category"`
}

type Config struct {
	Version    int      `json:"version"`
	Level      string   `json:"level"`
	Categories []string `json:"categories"`

	BlockDomains []string `json:"blockDomains"`
	AllowDomains []string `json:"allowDomains"`
	HostKeywords []string `json:"hostKeywords"`

	SafeSearch               bool   `json:"safeSearch"`
	YouTube                  string `json:"youtube"` // "strict" | "moderate" | "off"
	BlockUnsafeSearchEngines bool   `json:"blockUnsafeSearchEngines"`

	BlockVPN         bool     `json:"blockVPN"`         // VPN apps, ports and control domains
	BlockedProcesses []string `json:"blockedProcesses"` // image names to terminate
	BrowserPolicies  bool     `json:"browserPolicies"`  // no DoH, no private windows, no Tor, forced SafeSearch
	BlockPrivateMode bool     `json:"blockPrivateMode"` // disable Incognito/InPrivate

	Schedule Schedule `json:"schedule"`

	FocusDomains    []string `json:"focusDomains"`
	FocusCategories []string `json:"focusCategories"`

	ExtraLists []ListSource `json:"extraLists"`

	TimeLockHours int  `json:"timeLockHours"`
	LogBlocked    bool `json:"logBlocked"`
}

const (
	MinTimeLockHours = 1
	MaxTimeLockHours = 24 * 30
)

// Default returns the out-of-the-box configuration.
func Default() *Config {
	return &Config{
		Version:                  1,
		Level:                    "default",
		Categories:               append([]string(nil), blocklist.Levels["default"]...),
		HostKeywords:             append([]string(nil), blocklist.DefaultHostKeywords...),
		SafeSearch:               true,
		YouTube:                  "moderate",
		BlockUnsafeSearchEngines: true,
		BlockVPN:                 true,
		BlockedProcesses:         append([]string(nil), DefaultBlockedProcesses...),
		BrowserPolicies:          true,
		BlockPrivateMode:         true,
		FocusCategories:          []string{"social-networking", "risky-social", "chat-im"},
		FocusDomains:             []string{"youtube.com", "netflix.com", "twitch.tv"},
		ExtraLists: []ListSource{
			{Name: "HaGeZi NSFW", URL: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt", Category: "pornography"},
			{Name: "StevenBlack porn", URL: "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts", Category: "pornography"},
		},
		TimeLockHours: 72,
		LogBlocked:    true,
	}
}

// DefaultBlockedProcesses are VPN, proxy and Tor programs that are closed
// on sight. Names are matched case-insensitively; a trailing * is a prefix match.
var DefaultBlockedProcesses = []string{
	"tor.exe", "obfs4proxy.exe", "snowflake-client.exe", "lyrebird.exe", "conjure-client.exe",
	"psiphon3.exe", "psiphon.exe", "psiphon-tunnel-core.exe", "lantern.exe", "ultrasurf*", "u.exe",
	"openvpn.exe", "openvpn-gui.exe", "openvpnconnect.exe", "wireguard.exe", "wg.exe",
	"nordvpn.exe", "nordvpn-service.exe", "expressvpn.exe", "expressvpnd.exe", "protonvpn*", "protonvpnservice.exe",
	"windscribe*", "surfshark*", "tunnelbear*", "cyberghost*", "hotspotshield*", "hsscp.exe", "hydra.exe",
	"pia-client.exe", "pia-service.exe", "ipvanish*", "purevpn*", "hide.me*", "mullvad*", "ivpn*",
	"warp-svc.exe", "cloudflare warp.exe", "1.1.1.1.exe",
	"v2ray.exe", "xray.exe", "sing-box.exe", "clash*", "mihomo*", "nekoray.exe", "nekobox.exe", "v2rayn.exe",
	"shadowsocks*", "sslocal.exe", "outline*", "hiddify*", "tailscale*", "zerotier*",
	"urban-vpn*", "urbanvpn*", "betternet*", "hola*", "speedify*", "softether*", "vpngate*",
	"proxifier.exe", "freegate*", "dynaweb*",
}

// Clean normalizes lists (lower-case, de-duplicated, sorted).
func (c *Config) Clean() {
	c.BlockDomains = cleanDomains(c.BlockDomains)
	c.AllowDomains = cleanDomains(c.AllowDomains)
	c.FocusDomains = cleanDomains(c.FocusDomains)
	c.HostKeywords = cleanWords(c.HostKeywords)
	c.BlockedProcesses = cleanWords(c.BlockedProcesses)
	c.Categories = cleanCats(c.Categories)
	c.FocusCategories = cleanCats(c.FocusCategories)
	switch c.YouTube {
	case "strict", "moderate", "off":
	default:
		c.YouTube = "moderate"
	}
	if c.TimeLockHours < MinTimeLockHours {
		c.TimeLockHours = MinTimeLockHours
	}
	if c.TimeLockHours > MaxTimeLockHours {
		c.TimeLockHours = MaxTimeLockHours
	}
	c.Level = detectLevel(c.Categories)
}

func detectLevel(cats []string) string {
	for _, name := range []string{"minimal", "moderate", "default", "high"} {
		if sameSet(cats, blocklist.Levels[name]) {
			return name
		}
	}
	return "custom"
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	m := toSet(a)
	for _, x := range b {
		if !m[x] {
			return false
		}
	}
	return true
}

func cleanDomains(in []string) []string {
	m := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(strings.ToLower(s))
		s = strings.TrimPrefix(s, "https://")
		s = strings.TrimPrefix(s, "http://")
		if i := strings.IndexAny(s, "/?:"); i >= 0 {
			s = s[:i]
		}
		s = strings.TrimPrefix(s, "www.")
		if d := blocklist.Normalize(s); d != "" {
			m[d] = true
		}
	}
	return sortedKeys(m)
}

func cleanWords(in []string) []string {
	m := map[string]bool{}
	for _, s := range in {
		if s = strings.TrimSpace(strings.ToLower(s)); s != "" {
			m[s] = true
		}
	}
	return sortedKeys(m)
}

func cleanCats(in []string) []string {
	m := map[string]bool{}
	for _, s := range in {
		if _, ok := blocklist.CategoryIndex(s); ok {
			m[s] = true
		}
	}
	return sortedKeys(m)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func toSet(a []string) map[string]bool {
	m := make(map[string]bool, len(a))
	for _, x := range a {
		m[x] = true
	}
	return m
}

// Clone returns a deep copy.
func (c *Config) Clone() *Config {
	b, _ := json.Marshal(c)
	var n Config
	_ = json.Unmarshal(b, &n)
	return &n
}

// Load reads a config file. A missing file yields the defaults.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return Default(), nil
	}
	if err != nil {
		return nil, err
	}
	c := Default()
	if err := json.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	c.Clean()
	return c, nil
}

// Save writes the config atomically.
func (c *Config) Save(path string) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, b)
}

// WriteFileAtomic writes via a temp file and rename.
func WriteFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ---------- ratchet ----------

var youtubeRank = map[string]int{"off": 0, "moderate": 1, "strict": 2}

// Loosens lists every way in which next is less strict than prev.
// An empty result means the change can be applied without unlocking.
func Loosens(prev, next *Config) []string {
	var r []string
	if rm := removed(prev.Categories, next.Categories); len(rm) > 0 {
		r = append(r, "unblocks categories: "+strings.Join(rm, ", "))
	}
	if rm := removed(prev.BlockDomains, next.BlockDomains); len(rm) > 0 {
		r = append(r, "removes blocked sites: "+strings.Join(rm, ", "))
	}
	if add := removed(next.AllowDomains, prev.AllowDomains); len(add) > 0 {
		r = append(r, "allows sites: "+strings.Join(add, ", "))
	}
	if rm := removed(prev.HostKeywords, next.HostKeywords); len(rm) > 0 {
		r = append(r, "removes keywords: "+strings.Join(rm, ", "))
	}
	if prev.SafeSearch && !next.SafeSearch {
		r = append(r, "turns off SafeSearch")
	}
	if youtubeRank[next.YouTube] < youtubeRank[prev.YouTube] {
		r = append(r, "relaxes YouTube Restricted Mode")
	}
	if prev.BlockUnsafeSearchEngines && !next.BlockUnsafeSearchEngines {
		r = append(r, "allows search engines without SafeSearch")
	}
	if prev.BlockVPN && !next.BlockVPN {
		r = append(r, "allows VPNs")
	}
	if rm := removed(prev.BlockedProcesses, next.BlockedProcesses); len(rm) > 0 {
		r = append(r, "stops closing apps: "+strings.Join(rm, ", "))
	}
	if prev.BrowserPolicies && !next.BrowserPolicies {
		r = append(r, "removes browser lock-down")
	}
	if prev.BlockPrivateMode && !next.BlockPrivateMode {
		r = append(r, "allows private browsing")
	}
	if !scheduleSubset(next.Schedule, prev.Schedule) {
		r = append(r, "allows more internet time")
	}
	if rm := removed(prev.FocusDomains, next.FocusDomains); len(rm) > 0 {
		r = append(r, "removes focus-mode sites: "+strings.Join(rm, ", "))
	}
	if rm := removed(prev.FocusCategories, next.FocusCategories); len(rm) > 0 {
		r = append(r, "removes focus-mode categories: "+strings.Join(rm, ", "))
	}
	var pu, nu []string
	for _, l := range prev.ExtraLists {
		pu = append(pu, l.URL+"|"+l.Category)
	}
	for _, l := range next.ExtraLists {
		nu = append(nu, l.URL+"|"+l.Category)
	}
	if rm := removed(pu, nu); len(rm) > 0 {
		r = append(r, "removes extra blocklists")
	}
	if next.TimeLockHours < prev.TimeLockHours {
		r = append(r, fmt.Sprintf("shortens the time lock to %d h", next.TimeLockHours))
	}
	return r
}

// removed returns items in a that are not in b.
func removed(a, b []string) []string {
	m := toSet(b)
	var out []string
	for _, x := range a {
		if !m[x] {
			out = append(out, x)
		}
	}
	return out
}

// Minutes returns a 7x1440 bitmap of allowed minutes. A disabled schedule
// allows everything.
func (s Schedule) Minutes() [7][1440]bool {
	var m [7][1440]bool
	if !s.Enabled {
		for d := 0; d < 7; d++ {
			for i := 0; i < 1440; i++ {
				m[d][i] = true
			}
		}
		return m
	}
	for d := 0; d < 7; d++ {
		for _, w := range s.Days[d] {
			a, okA := parseHM(w.Start)
			b, okB := parseHM(w.End)
			if !okA || !okB {
				continue
			}
			if b <= a { // crosses midnight: a..24:00 then 0..b on the next day
				for i := a; i < 1440; i++ {
					m[d][i] = true
				}
				for i := 0; i < b; i++ {
					m[(d+1)%7][i] = true
				}
				continue
			}
			for i := a; i < b; i++ {
				m[d][i] = true
			}
		}
	}
	return m
}

// Allowed reports whether minute-of-day on weekday is allowed.
func (s Schedule) Allowed(weekday, minute int) bool {
	if !s.Enabled {
		return true
	}
	m := s.Minutes()
	return m[weekday%7][minute%1440]
}

func scheduleSubset(next, prev Schedule) bool {
	a, b := next.Minutes(), prev.Minutes()
	for d := 0; d < 7; d++ {
		for i := 0; i < 1440; i++ {
			if a[d][i] && !b[d][i] {
				return false
			}
		}
	}
	return true
}

func parseHM(s string) (int, bool) {
	var h, m int
	if _, err := fmt.Sscanf(s, "%d:%d", &h, &m); err != nil {
		return 0, false
	}
	if h == 24 && m == 0 {
		return 1440, true
	}
	if h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}
