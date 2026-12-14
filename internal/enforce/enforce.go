// Package enforce applies the operating-system side of the filter: it points
// every network adapter at the local filter, blocks DNS and encrypted-DNS
// bypasses in the firewall, locks browsers down with policies, closes VPN /
// Tor programs, and hardens the services and files against removal.
//
// Apply is idempotent and runs every few seconds; anything that was undone
// is put back and reported as a tamper event.
package enforce

import (
	"net/netip"
	"sort"
	"strings"

	"steadfast/internal/config"
)

const (
	FilterService = "SteadfastFilter"
	GuardService  = "SteadfastGuard"
	DisplayName   = "Steadfast Web Filter"
	RuleGroup     = "Steadfast"
	DashboardAddr = "127.0.0.1:8484"
)

// Settings is what Apply needs from the config.
type Settings struct {
	BrowserPolicies  bool
	BlockPrivateMode bool
	YouTube          string
	SafeSearch       bool
	BlockVPN         bool
	BlockedProcesses []string
	AllowedDNS       []string // remote resolvers port 53 may reach
}

func FromConfig(c *config.Config, familyResolvers []string) Settings {
	return Settings{
		BrowserPolicies:  c.BrowserPolicies,
		BlockPrivateMode: c.BlockPrivateMode,
		YouTube:          c.YouTube,
		SafeSearch:       c.SafeSearch,
		BlockVPN:         c.BlockVPN,
		BlockedProcesses: c.BlockedProcesses,
		AllowedDNS:       familyResolvers,
	}
}

// PublicResolverIPs are blocked outright (all ports) so apps cannot use
// DNS-over-HTTPS/TLS/QUIC with hard-coded addresses.
var PublicResolverIPs = []string{
	"8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844", // Google
	"1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001", // Cloudflare (unfiltered)
	"1.1.1.2", "1.0.0.2", "2606:4700:4700::1112", "2606:4700:4700::1002", // Cloudflare (malware only)
	"9.9.9.9", "149.112.112.112", "9.9.9.10", "149.112.112.10", "9.9.9.11", "149.112.112.11",
	"2620:fe::fe", "2620:fe::9", "2620:fe::10", "2620:fe::fe:10", "2620:fe::11", "2620:fe::fe:11", // Quad9
	"208.67.222.222", "208.67.220.220", "208.67.222.220", "208.67.220.222",
	"2620:119:35::35", "2620:119:53::53", // OpenDNS (unfiltered)
	"94.140.14.14", "94.140.15.15", "94.140.14.140", "94.140.14.141",
	"2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff", "2a10:50c0::1:ff", "2a10:50c0::2:ff", // AdGuard
	"185.228.168.9", "185.228.169.9", // CleanBrowsing security (no adult filter)
	"76.76.2.0", "76.76.10.0", "76.76.2.1", "76.76.10.1", // Control D
	"194.242.2.2", "194.242.2.3", "194.242.2.4", "194.242.2.5", "194.242.2.9", // Mullvad
	"45.90.28.0/24", "45.90.30.0/24", // NextDNS anycast
	"156.154.70.1", "156.154.71.1", // Neustar/UltraDNS
	"64.6.64.6", "64.6.65.6", // Verisign
	"77.88.8.8", "77.88.8.1", // Yandex basic
	"4.2.2.1", "4.2.2.2", "4.2.2.3", "4.2.2.4", "4.2.2.5", "4.2.2.6", // Level3
	"84.200.69.80", "84.200.70.40", // DNS.WATCH
	"185.222.222.222", "45.11.45.11", // DNS.SB
	"193.110.81.0", "185.253.5.0", // dns0.eu
}

// VPN and Tor ports blocked when BlockVPN is on.
var (
	VPNPortsUDP = "500,1194,1701,4500,51820,51821"
	VPNPortsTCP = "1194,1723,9001,9030,9050,9051,9150,9151"
)

// complement returns the ranges of the address family of fam (4 or 6) that
// are NOT covered by keep, formatted for netsh ("a-b,c-d").
func complement(keep []string, fam int) string {
	type rng struct{ lo, hi netip.Addr }
	var ks []rng
	for _, k := range keep {
		if p, err := netip.ParsePrefix(k); err == nil {
			p = p.Masked()
			if (fam == 4) != p.Addr().Is4() {
				continue
			}
			ks = append(ks, rng{p.Addr(), lastAddr(p)})
			continue
		}
		a, err := netip.ParseAddr(k)
		if err != nil || (fam == 4) != a.Is4() {
			continue
		}
		ks = append(ks, rng{a, a})
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i].lo.Less(ks[j].lo) })
	var lo netip.Addr
	var max netip.Addr
	if fam == 4 {
		lo = netip.MustParseAddr("0.0.0.0")
		max = netip.MustParseAddr("255.255.255.255")
	} else {
		lo = netip.MustParseAddr("::")
		max = netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
	}
	var out []string
	done := false
	for _, k := range ks {
		if done {
			break
		}
		if lo.Less(k.lo) {
			out = append(out, span(lo, k.lo.Prev()))
		}
		if !k.hi.Less(lo) {
			if k.hi == max {
				done = true
				break
			}
			lo = k.hi.Next()
		}
	}
	if !done {
		out = append(out, span(lo, max))
	}
	return strings.Join(out, ",")
}

func span(a, b netip.Addr) string {
	if a == b {
		return a.String()
	}
	return a.String() + "-" + b.String()
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	bits := p.Bits()
	for i := range b {
		for j := 7; j >= 0; j-- {
			if i*8+(7-j) >= bits {
				b[i] |= 1 << uint(j)
			}
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// DNSAllowList is loopback plus the family resolvers.
func DNSAllowList(family []string) []string {
	return append([]string{"127.0.0.0/8", "::1"}, family...)
}

// MatchProcess reports whether exe (lower-case image name) matches a pattern.
// A trailing * makes the pattern a prefix match.
func MatchProcess(exe string, patterns []string) bool {
	exe = strings.ToLower(exe)
	for _, p := range patterns {
		if strings.HasSuffix(p, "*") {
			if strings.HasPrefix(exe, strings.TrimSuffix(p, "*")) {
				return true
			}
		} else if exe == p {
			return true
		}
	}
	return false
}

// SanitizeHosts comments out hosts lines that map names to public IPs.
// Loopback, unspecified and private (LAN) addresses are kept.
func SanitizeHosts(text string) (string, []string) {
	lines := strings.Split(text, "\n")
	var removed []string
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		f := strings.Fields(t)
		if len(f) < 2 {
			continue
		}
		ip, err := netip.ParseAddr(f[0])
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
			continue
		}
		lines[i] = "# disabled by Steadfast: " + t
		removed = append(removed, t)
	}
	return strings.Join(lines, "\n"), removed
}
