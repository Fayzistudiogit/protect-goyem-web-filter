package enforce

import (
	"strings"
	"testing"
)

func TestComplement4(t *testing.T) {
	got := complement([]string{"127.0.0.0/8", "1.1.1.3", "1.0.0.3", "::1"}, 4)
	want := "0.0.0.0-1.0.0.2,1.0.0.4-1.1.1.2,1.1.1.4-126.255.255.255,128.0.0.0-255.255.255.255"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestComplement6(t *testing.T) {
	got := complement(DNSAllowList([]string{"2606:4700:4700::1113"}), 6)
	if !strings.HasPrefix(got, "::,::2-2606:4700:4700::1112,2606:4700:4700::1114-ffff") {
		t.Fatalf("got %s", got)
	}
}

func TestMatchProcess(t *testing.T) {
	p := []string{"tor.exe", "nordvpn*"}
	if !MatchProcess("Tor.exe", p) || !MatchProcess("NordVPN.exe", p) || MatchProcess("torrent.exe", p) {
		t.Fatal("match wrong")
	}
}

func TestSanitizeHosts(t *testing.T) {
	in := "# comment\r\n127.0.0.1 localhost\r\n0.0.0.0 ads.example\r\n192.168.1.5 nas\r\n66.254.114.41 www.pornhub.com\r\n"
	out, rm := SanitizeHosts(in)
	if len(rm) != 1 || !strings.Contains(out, "# disabled by Steadfast: 66.254.114.41 www.pornhub.com") || !strings.Contains(out, "192.168.1.5 nas") {
		t.Fatalf("%q %v", out, rm)
	}
}
