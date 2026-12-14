package enforce

import (
	"errors"
	"log"
)

// Noop is used for development on non-Windows systems: it only logs.
type Noop struct{ Listen []string }

func (n Noop) DNSListen() []string {
	if len(n.Listen) > 0 {
		return n.Listen
	}
	return []string{"127.0.0.1:5353"}
}
func (Noop) Apply(Settings) []string           { return nil }
func (Noop) KillBlocked([]string) []string     { return nil }
func (Noop) Harden() []string                  { return nil }
func (Noop) IsAdminMember(string) bool         { return true }
func (Noop) RestoreAdmin(string, string) error { return nil }
func (Noop) Uninstall() error                  { log.Print("noop: uninstall"); return nil }
func (Noop) Lockdown(string) (string, string, error) {
	return "", "", errors.New("account lock-down is only available on Windows")
}
func (Noop) Demote(string) error                  { return nil }
func (Noop) ConsoleUser() (string, string, error) { return "S-1-5-21-0-0-0-1001", "devuser", nil }
func (Noop) FlushOSCache()                        {}
