package config

import (
	"strings"
	"testing"
)

func TestRatchet(t *testing.T) {
	base := Default()
	base.Clean()

	stricter := base.Clone()
	stricter.Categories = append(stricter.Categories, "social-networking")
	stricter.BlockDomains = []string{"example.com"}
	stricter.YouTube = "strict"
	stricter.TimeLockHours = 100
	stricter.Schedule.Enabled = true
	stricter.Schedule.Days[1] = []Window{{"08:00", "20:00"}}
	stricter.Clean()
	if r := Loosens(base, stricter); len(r) != 0 {
		t.Fatalf("stricter change flagged: %v", r)
	}

	looser := []func(c *Config){
		func(c *Config) { c.Categories = c.Categories[1:] },
		func(c *Config) { c.AllowDomains = []string{"pornhub.com"} },
		func(c *Config) { c.SafeSearch = false },
		func(c *Config) { c.YouTube = "off" },
		func(c *Config) { c.TimeLockHours = 2 },
		func(c *Config) { c.BlockVPN = false },
		func(c *Config) { c.HostKeywords = nil },
		func(c *Config) { c.BrowserPolicies = false },
		func(c *Config) { c.ExtraLists = nil },
	}
	for i, f := range looser {
		n := base.Clone()
		f(n)
		n.Clean()
		if r := Loosens(base, n); len(r) == 0 {
			t.Errorf("case %d: loosening not detected", i)
		}
	}

	// Widening a schedule is loosening; turning one off is too.
	n := stricter.Clone()
	n.Schedule.Days[1] = []Window{{"07:00", "20:00"}}
	if r := Loosens(stricter, n); len(r) == 0 || !strings.Contains(r[0], "internet time") {
		t.Errorf("wider schedule not detected: %v", r)
	}
	n = stricter.Clone()
	n.Schedule.Enabled = false
	if r := Loosens(stricter, n); len(r) == 0 {
		t.Errorf("disabling schedule not detected")
	}
}

func TestScheduleMidnight(t *testing.T) {
	s := Schedule{Enabled: true}
	s.Days[5] = []Window{{"20:00", "02:00"}} // Friday night into Saturday
	if !s.Allowed(5, 21*60) || !s.Allowed(6, 60) || s.Allowed(6, 3*60) || s.Allowed(5, 19*60) {
		t.Fatal("midnight window wrong")
	}
}

func TestCleanDomains(t *testing.T) {
	c := Default()
	c.BlockDomains = []string{"https://www.Example.com/path?q=1", "  foo.org ", "bad domain", "1.2.3.4"}
	c.Clean()
	if strings.Join(c.BlockDomains, ",") != "example.com,foo.org" {
		t.Fatalf("got %v", c.BlockDomains)
	}
	if c.Level != "default" {
		t.Fatalf("level %s", c.Level)
	}
}
