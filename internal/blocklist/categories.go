package blocklist

// Category describes one blockable category. The order of Categories is
// the bit order used in masks, so only ever append to it.
type Category struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Group string `json:"group"`
	Desc  string `json:"desc"`
}

var Categories = []Category{
	{"pornography", "Pornography", "Adult", "Explicit sexual content"},
	{"adult-mature", "Adult / mature", "Adult", "Mature content, including sites with lots of NSFW material"},
	{"nudity", "Nudity", "Adult", "Nudity, including non-sexual"},
	{"intimate-apparel", "Lingerie & swimwear", "Adult", "Intimate apparel"},
	{"personals-dating", "Dating & personals", "Adult", "Dating, hookup and personals sites"},
	{"sex-education", "Sex education", "Adult", "Sexual health and education"},
	{"alternative-sexuality", "Alternative sexuality", "Adult", "Fetish and alternative sexuality"},
	{"risky-social", "NSFW-heavy social sites", "Adult", "Reddit, Tumblr, Imgur, 4chan and similar sites where explicit content is one click away"},
	{"open-image-search", "Open image search", "Adult", "Reverse and unfiltered image search engines"},
	{"proxy-avoidance", "Proxies & VPNs", "Bypass", "Web proxies, VPN services and anonymizers used to get around filters"},
	{"p2p", "Peer-to-peer", "Bypass", "File sharing and torrents"},
	{"malware-spyware", "Malware", "Security", "Malware and spyware sites"},
	{"phishing", "Phishing", "Security", "Phishing and scam sites"},
	{"suspicious", "Suspicious", "Security", "Suspicious sites"},
	{"hacking", "Hacking", "Security", "Hacking tools and cracks"},
	{"gambling", "Gambling", "Lifestyle", "Betting and casinos"},
	{"illegal-drugs", "Illegal drugs", "Lifestyle", "Illegal drugs"},
	{"alcohol", "Alcohol", "Lifestyle", "Alcohol"},
	{"tobacco", "Tobacco", "Lifestyle", "Tobacco"},
	{"weapons", "Weapons", "Lifestyle", "Weapons"},
	{"violence-hate", "Violence & hate", "Lifestyle", "Violent and hateful content"},
	{"extreme", "Extreme", "Lifestyle", "Gore and extreme content"},
	{"abortion", "Abortion", "Lifestyle", "Abortion"},
	{"alternative-spirituality", "Alternative spirituality", "Lifestyle", "Occult and alternative spirituality"},
	{"lgbt", "LGBT", "Lifestyle", "LGBT topics"},
	{"social-networking", "Social networks", "Distraction", "Facebook, Instagram, TikTok, X and others"},
	{"chat-im", "Chat & messaging", "Distraction", "Chat and instant messaging"},
	{"newsgroups-forums", "Forums", "Distraction", "Forums and newsgroups"},
	{"personal-pages", "Personal pages & blogs", "Distraction", "Personal pages and blog hosts"},
	{"unrated", "Unrated", "Other", "Unrated"},
}

var catIndex = func() map[string]int {
	m := map[string]int{}
	for i, c := range Categories {
		m[c.Key] = i
	}
	return m
}()

// CategoryIndex returns the bit index of a category key.
func CategoryIndex(key string) (int, bool) {
	i, ok := catIndex[key]
	return i, ok
}

// Mask returns the bitmask for a set of category keys.
func Mask(keys []string) uint32 {
	var m uint32
	for _, k := range keys {
		if i, ok := catIndex[k]; ok {
			m |= 1 << uint(i)
		}
	}
	return m
}

// FirstCategory returns the key of the lowest set bit of mask that is also
// in enabled.
func FirstCategory(mask uint32) string {
	for i := range Categories {
		if mask&(1<<uint(i)) != 0 {
			return Categories[i].Key
		}
	}
	return ""
}

// Levels are presets. They mirror K9's levels, with the adult categories
// always present.
var Levels = map[string][]string{
	"minimal": {"pornography", "malware-spyware", "phishing", "proxy-avoidance"},
	"moderate": {"pornography", "adult-mature", "nudity", "proxy-avoidance", "gambling", "hacking",
		"illegal-drugs", "phishing", "malware-spyware", "extreme", "violence-hate", "suspicious"},
	"default": {"pornography", "adult-mature", "alternative-sexuality", "extreme", "gambling", "hacking",
		"illegal-drugs", "intimate-apparel", "nudity", "personals-dating", "phishing", "malware-spyware",
		"proxy-avoidance", "sex-education", "abortion", "suspicious", "violence-hate", "open-image-search"},
	"high": {"pornography", "adult-mature", "alternative-sexuality", "alternative-spirituality", "abortion",
		"alcohol", "chat-im", "extreme", "gambling", "hacking", "illegal-drugs", "intimate-apparel", "lgbt",
		"malware-spyware", "newsgroups-forums", "nudity", "open-image-search", "p2p", "personal-pages",
		"personals-dating", "phishing", "proxy-avoidance", "sex-education", "social-networking", "suspicious",
		"tobacco", "unrated", "violence-hate", "weapons", "risky-social"},
}

// BuiltinLists are small curated lists compiled in alongside the big ones.
var BuiltinLists = map[string][]string{
	// Adult top-level domains (matched as suffixes).
	"pornography": {"xxx", "porn", "sex", "adult"},
	"risky-social": {
		"reddit.com", "redd.it", "redditmedia.com", "reddituploads.com", "redgifs.com",
		"tumblr.com", "imgur.com", "4chan.org", "4channel.org", "4cdn.org",
		"x.com", "twitter.com", "twimg.com", "bsky.app", "bsky.social",
		"pixiv.net", "deviantart.com", "fansly.com", "onlyfans.com", "patreon.com",
		"gelbooru.com", "danbooru.donmai.us", "rule34.xxx", "e621.net", "kemono.su", "coomer.su",
		"telegra.ph", "erome.com", "motherless.com", "lewdzone.com",
	},
	"open-image-search": {
		"tineye.com", "saucenao.com", "iqdb.org", "pimeyes.com", "facecheck.id", "same.energy",
		"yandex.com", "yandex.ru", "images.search.yahoo.com", "lens.google", "search.brave.com",
		"startpage.com", "searx.org", "searx.be", "searxng.org", "mojeek.com",
	},
}

// BypassResolvers are public encrypted-DNS endpoints that would let a
// browser or app skip the filter. They are always blocked while protection
// is on.
var BypassResolvers = []string{
	"dns.google", "dns.google.com", "8888.google", "dns64.dns.google",
	"cloudflare-dns.com", "one.one.one.one", "1dot1dot1dot1.cloudflare-dns.com",
	"dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net", "quad9.net",
	"doh.opendns.com", "dns.opendns.com", "doh.familyshield.opendns.com", "dns.umbrella.com", "doh.umbrella.com",
	"dns.adguard.com", "dns.adguard-dns.com", "dns-unfiltered.adguard.com", "unfiltered.adguard-dns.com", "adguard-dns.io",
	"nextdns.io", "dns.nextdns.io",
	"cleanbrowsing.org",
	"controld.com", "dns.controld.com", "freedns.controld.com",
	"dns.mullvad.net", "doh.mullvad.net", "adblock.dns.mullvad.net", "base.dns.mullvad.net",
	"doh.libredns.gr", "doh.dns.sb", "dns.sb", "doh.pub", "dns.pub", "dns.alidns.com", "alidns.com", "dns.twnic.tw",
	"odvr.nic.cz", "dns.switch.ch", "doh.ffmuc.net", "dnsforge.de", "dns.digitale-gesellschaft.ch",
	"doh.applied-privacy.net", "dns0.eu", "dns.watch", "resolver2.dns.watch", "rethinkdns.com", "sky.rethinkdns.com",
	"basic.rethinkdns.com", "max.rethinkdns.com", "doh.xfinity.com", "dns.comss.one", "dns.decloudus.com",
	"doh.360.cn", "dot.360.cn", "dns.brahma.world", "doh.tiar.app", "dns.aa.net.uk", "dns.njal.la",
}

// VPNDomains are control-plane domains of popular VPN / tunnel apps.
var VPNDomains = []string{
	"cloudflareclient.com", "cloudflarewarp.com", "warp.plus",
	"nordvpn.com", "nordvpn.net", "nordcdn.com", "expressvpn.com", "expressapisv2.net", "xvservice.net",
	"protonvpn.com", "protonvpn.ch", "surfshark.com", "windscribe.com", "windscribe.net",
	"tunnelbear.com", "cyberghostvpn.com", "hotspotshield.com", "hsselite.com", "privateinternetaccess.com",
	"ipvanish.com", "purevpn.com", "hide.me", "hidemyass.com", "torguard.net", "mullvad.net", "ivpn.net",
	"psiphon.ca", "psiphon3.com", "getlantern.org", "lantern.io", "ultrasurf.us", "torproject.org", "tor.eff.org",
	"urban-vpn.com", "hola.org", "holavpn.net", "betternet.co", "zenmate.com", "browsec.com", "setupvpn.com",
	"touchvpn.net", "vpnbook.com", "veepn.com", "planetfreevpn.com", "1clickvpn.com", "uvpn.me",
	"opera-proxy.net", "sec-tunnel.com", "free-avpn.com", "x-vpn.com", "aerovpn.com", "vpnunlimited.com",
	"privadovpn.com", "atlasvpn.com", "goosevpn.com", "speedify.com", "connectify.me", "tailscale.com",
	"zerotier.com", "ngrok.com", "outline.org", "getoutline.org", "v2ray.com", "v2fly.org", "shadowsocks.org",
}

// Canary domains get NXDOMAIN so apps disable their own DoH / relays.
var Canary = []string{
	"use-application-dns.net",                                      // Firefox: disables automatic DoH
	"mask.icloud.com", "mask-h2.icloud.com", "mask-api.icloud.com", // iCloud Private Relay
}

// DefaultHostKeywords are matched against hostnames (not URL paths).
// They are chosen to avoid common false positives (no "sex" -> Essex).
var DefaultHostKeywords = []string{
	"porn", "xxx", "hentai", "xvideo", "xnxx", "xhamster", "redtube", "youporn", "brazzers",
	"chaturbate", "stripchat", "camsoda", "livejasmin", "bongacams", "onlyfans", "nsfw",
	"milf", "nudes", "erotic", "fetish", "bdsm", "camgirl", "sexcam", "sexvideo", "freesex",
	"sexchat", "pussy", "boobs", "tits", "blowjob", "nude-", "-nude", "rule34", "spankbang",
}

// SafeSearch-less search engines that cannot be forced into safe mode.
var UnsafeSearchEngines = []string{
	"search.brave.com", "startpage.com", "www.startpage.com", "searx.org", "searx.be", "searxng.org",
	"mojeek.com", "www.mojeek.com", "presearch.com", "search.marginalia.nu", "yep.com", "swisscows.com",
	"metager.org",
}
