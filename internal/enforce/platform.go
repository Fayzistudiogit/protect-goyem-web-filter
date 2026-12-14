package enforce

// Platform is the OS integration used by the service.
type Platform interface {
	// DNSListen returns the addresses the DNS server should bind.
	DNSListen() []string
	// Apply re-applies DNS settings, firewall rules and policies. It returns
	// a description of everything it had to repair.
	Apply(s Settings) []string
	// KillBlocked closes blocked programs and returns their names.
	KillBlocked(patterns []string) []string
	// Harden protects services, files and registry keys, and makes sure the
	// guard service, the repair tasks and both program copies exist.
	Harden() []string
	// Lockdown creates a hidden administrator with a random password and
	// removes the given user from the Administrators group.
	Lockdown(userSID string) (adminName, password string, err error)
	// RestoreAdmin puts userSID back into Administrators and deletes adminName.
	RestoreAdmin(userSID, adminName string) error
	// IsAdminMember reports whether userSID is in the Administrators group.
	IsAdminMember(userSID string) bool
	// Demote removes userSID from Administrators (after the admin password is sealed).
	Demote(userSID string) error
	// ConsoleUser returns the SID and name of the user signed in at the screen.
	ConsoleUser() (sid, name string, err error)
	// FlushOSCache clears the operating system's DNS cache.
	FlushOSCache()
	// Uninstall removes everything. The calling service exits afterwards.
	Uninstall() error
}
