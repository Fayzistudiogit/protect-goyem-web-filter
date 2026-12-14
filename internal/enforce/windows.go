//go:build windows

package enforce

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// ---------- paths ----------

func ProgramDir() string {
	pf := os.Getenv("ProgramW6432")
	if pf == "" {
		pf = os.Getenv("ProgramFiles")
	}
	if pf == "" {
		pf = `C:\Program Files`
	}
	return filepath.Join(pf, "Steadfast")
}

func DataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "Steadfast")
}

func MainExe() string  { return filepath.Join(ProgramDir(), "steadfast.exe") }
func GuardExe() string { return filepath.Join(DataDir(), "bin", "steadfast-guard.exe") }

// ---------- helpers ----------

func run(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func sys32(exe string) string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", exe)
}

func netsh(args ...string) error {
	out, err := run(sys32("netsh.exe"), args...)
	if err != nil {
		return fmt.Errorf("netsh %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(out))
	}
	return nil
}

// powershell runs a script with extra environment variables (used to pass
// secrets without putting them on the command line).
func powershell(script string, env ...string) (string, error) {
	// -EncodedCommand (UTF-16LE, base64) avoids every command-line quoting problem.
	u := utf16.Encode([]rune(script))
	raw := make([]byte, len(u)*2)
	for i, c := range u {
		raw[2*i], raw[2*i+1] = byte(c), byte(c>>8)
	}
	cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`),
		"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(raw))
	cmd.Env = append(os.Environ(), env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("powershell: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// Windows implements Platform.
type Windows struct {
	Role string // "filter" or "guard"

	mu           sync.Mutex
	lastFullFW   time.Time
	lastTaskTime time.Time
	lastSettings string
}

func NewWindows(role string) *Windows { return &Windows{Role: role} }

func (w *Windows) DNSListen() []string { return []string{"127.0.0.1:53", "[::1]:53"} }

// ---------- adapters ----------

func adapters() ([]*windows.IpAdapterAddresses, error) {
	size := uint32(16 * 1024)
	for i := 0; i < 5; i++ {
		buf := make([]byte, size)
		p := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST, 0, p, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return nil, err
		}
		var out []*windows.IpAdapterAddresses
		for a := p; a != nil; a = a.Next {
			out = append(out, a)
		}
		return out, nil
	}
	return nil, fmt.Errorf("GetAdaptersAddresses: buffer keeps growing")
}

func regString(root registry.Key, path, name string) (string, bool) {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return "", false
	}
	defer k.Close()
	v, _, err := k.GetStringValue(name)
	if err != nil {
		return "", true
	}
	return v, true
}

func (w *Windows) applyAdapterDNS() []string {
	var fixed []string
	as, err := adapters()
	if err != nil {
		log.Printf("adapters: %v", err)
		return nil
	}
	for _, a := range as {
		if a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		guid := windows.BytePtrToString(a.AdapterName)
		friendly := windows.UTF16PtrToString(a.FriendlyName)
		if a.IfIndex != 0 {
			v, ok := regString(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\`+guid, "NameServer")
			if ok && strings.TrimSpace(v) != "127.0.0.1" {
				if err := netsh("interface", "ipv4", "set", "dnsservers", "name="+strconv.Itoa(int(a.IfIndex)),
					"source=static", "address=127.0.0.1", "register=primary", "validate=no"); err == nil {
					fixed = append(fixed, fmt.Sprintf("IPv4 DNS on %q was %q", friendly, v))
				}
			}
		}
		if a.Ipv6IfIndex != 0 {
			v, ok := regString(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\`+guid, "NameServer")
			if ok && strings.TrimSpace(v) != "::1" {
				if err := netsh("interface", "ipv6", "set", "dnsservers", "name="+strconv.Itoa(int(a.Ipv6IfIndex)),
					"source=static", "address=::1", "register=primary", "validate=no"); err == nil {
					fixed = append(fixed, fmt.Sprintf("IPv6 DNS on %q was %q", friendly, v))
				}
			}
		}
	}
	if len(fixed) > 0 {
		run(sys32("ipconfig.exe"), "/flushdns")
	}
	return fixed
}

func restoreAdapterDNS() {
	as, err := adapters()
	if err != nil {
		return
	}
	for _, a := range as {
		if a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		if a.IfIndex != 0 {
			netsh("interface", "ipv4", "set", "dnsservers", "name="+strconv.Itoa(int(a.IfIndex)), "source=dhcp")
		}
		if a.Ipv6IfIndex != 0 {
			netsh("interface", "ipv6", "set", "dnsservers", "name="+strconv.Itoa(int(a.Ipv6IfIndex)), "source=dhcp")
		}
	}
	run(sys32("ipconfig.exe"), "/flushdns")
}

// ---------- firewall ----------

type fwRule struct {
	name string
	args []string
}

func firewallRules(s Settings) []fwRule {
	allow := append(DNSAllowList(s.AllowedDNS), "::", "0.0.0.0")
	remote := complement(allow, 4) + "," + complement(allow, 6)
	rules := []fwRule{
		{"Steadfast-Block-Outside-DNS-UDP", []string{"dir=out", "action=block", "protocol=UDP", "remoteport=53", "remoteip=" + remote}},
		{"Steadfast-Block-Outside-DNS-TCP", []string{"dir=out", "action=block", "protocol=TCP", "remoteport=53", "remoteip=" + remote}},
		{"Steadfast-Block-DNS-over-TLS", []string{"dir=out", "action=block", "protocol=TCP", "remoteport=853"}},
		{"Steadfast-Block-DNS-over-QUIC", []string{"dir=out", "action=block", "protocol=UDP", "remoteport=853,784,8853"}},
		{"Steadfast-Block-Public-Resolvers", []string{"dir=out", "action=block", "protocol=any", "remoteip=" + strings.Join(PublicResolverIPs, ",")}},
	}
	if s.BlockVPN {
		rules = append(rules,
			fwRule{"Steadfast-Block-VPN-Tor-UDP", []string{"dir=out", "action=block", "protocol=UDP", "remoteport=" + VPNPortsUDP}},
			fwRule{"Steadfast-Block-VPN-Tor-TCP", []string{"dir=out", "action=block", "protocol=TCP", "remoteport=" + VPNPortsTCP}},
		)
	}
	return rules
}

const fwRulesKey = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`

// activeRuleNames returns the names of active firewall rules in our set.
func activeRuleNames() map[string]bool {
	out := map[string]bool{}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, fwRulesKey, registry.QUERY_VALUE)
	if err != nil {
		return out
	}
	defer k.Close()
	names, _ := k.ReadValueNames(-1)
	for _, n := range names {
		v, _, err := k.GetStringValue(n)
		if err != nil || !strings.Contains(v, "|Name=Steadfast") {
			continue
		}
		if !strings.Contains(v, "|Active=TRUE|") {
			continue
		}
		i := strings.Index(v, "|Name=")
		name := v[i+6:]
		if j := strings.IndexByte(name, '|'); j >= 0 {
			name = name[:j]
		}
		out[name] = true
	}
	return out
}

func firewallEnabled() bool {
	for _, p := range []string{"DomainProfile", "StandardProfile", "PublicProfile"} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\`+p, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		v, _, err := k.GetIntegerValue("EnableFirewall")
		k.Close()
		if err == nil && v == 0 {
			return false
		}
	}
	return true
}

func (w *Windows) applyFirewall(s Settings, sig string) []string {
	var fixed []string
	if !firewallEnabled() {
		if netsh("advfirewall", "set", "allprofiles", "state", "on") == nil {
			fixed = append(fixed, "Windows Firewall was turned off")
		}
	}
	rules := firewallRules(s)
	w.mu.Lock()
	full := time.Since(w.lastFullFW) > 5*time.Minute || sig != w.lastSettings
	w.mu.Unlock()
	active := activeRuleNames()
	want := map[string]bool{}
	for _, r := range rules {
		want[r.name] = true
		if full || !active[r.name] {
			if !full && !active[r.name] {
				fixed = append(fixed, "firewall rule missing: "+r.name)
			}
			netsh("advfirewall", "firewall", "delete", "rule", "name="+r.name)
			args := append([]string{"advfirewall", "firewall", "add", "rule", "name=" + r.name}, r.args...)
			args = append(args, "enable=yes", "profile=any", "interfacetype=any")
			if err := netsh(args...); err != nil {
				log.Print(err)
			}
		}
	}
	// Remove rules that the current settings no longer want (e.g. VPN rules after unlock).
	for name := range active {
		if !want[name] {
			netsh("advfirewall", "firewall", "delete", "rule", "name="+name)
		}
	}
	if full {
		w.mu.Lock()
		w.lastFullFW = time.Now()
		w.mu.Unlock()
	}
	return fixed
}

func removeFirewall() {
	for name := range activeRuleNames() {
		netsh("advfirewall", "firewall", "delete", "rule", "name="+name)
	}
	for _, r := range firewallRules(Settings{BlockVPN: true}) {
		netsh("advfirewall", "firewall", "delete", "rule", "name="+r.name)
	}
}

// ---------- policies ----------

type regValue struct {
	path  string
	name  string
	dword uint32
	sz    string
	isSZ  bool
}

func dw(path, name string, v uint32) regValue { return regValue{path: path, name: name, dword: v} }
func sz(path, name, v string) regValue        { return regValue{path: path, name: name, sz: v, isSZ: true} }

var chromium = []string{
	`SOFTWARE\Policies\Google\Chrome`,
	`SOFTWARE\Policies\Microsoft\Edge`,
	`SOFTWARE\Policies\BraveSoftware\Brave`,
	`SOFTWARE\Policies\Chromium`,
}

func policyValues(s Settings) []regValue {
	v := []regValue{
		dw(`SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`, "DoHPolicy", 1), // prohibit Windows DoH
	}
	if !s.BrowserPolicies {
		return v
	}
	yt := uint32(0)
	switch s.YouTube {
	case "moderate":
		yt = 1
	case "strict":
		yt = 2
	}
	for _, p := range chromium {
		v = append(v, sz(p, "DnsOverHttpsMode", "off"))
		if s.SafeSearch {
			v = append(v, dw(p, "ForceGoogleSafeSearch", 1))
		}
		if yt > 0 {
			v = append(v, dw(p, "ForceYouTubeRestrict", yt))
		}
		if s.BlockPrivateMode {
			if strings.HasSuffix(p, "Edge") {
				v = append(v, dw(p, "InPrivateModeAvailability", 1))
			} else {
				v = append(v, dw(p, "IncognitoModeAvailability", 1))
			}
		}
		if s.BlockVPN {
			v = append(v, sz(p, "ProxyMode", "direct"))
		}
	}
	if s.SafeSearch {
		v = append(v, dw(`SOFTWARE\Policies\Microsoft\Edge`, "ForceBingSafeSearch", 2))
	}
	if s.BlockVPN {
		v = append(v,
			dw(`SOFTWARE\Policies\BraveSoftware\Brave`, "TorDisabled", 1),
			dw(`SOFTWARE\Policies\BraveSoftware\Brave`, "BraveVPNDisabled", 1),
			sz(`SOFTWARE\Policies\Mozilla\Firefox\Proxy`, "Mode", "none"),
			dw(`SOFTWARE\Policies\Mozilla\Firefox\Proxy`, "Locked", 1),
		)
	}
	v = append(v,
		dw(`SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS`, "Enabled", 0),
		dw(`SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS`, "Locked", 1),
	)
	if s.BlockPrivateMode {
		v = append(v, dw(`SOFTWARE\Policies\Mozilla\Firefox`, "DisablePrivateBrowsing", 1))
	}
	return v
}

// allPolicyValues is every value we may ever write (for clean-up).
func allPolicyValues() []regValue {
	return policyValues(Settings{BrowserPolicies: true, BlockPrivateMode: true, YouTube: "strict", SafeSearch: true, BlockVPN: true})
}

func ensure(v regValue) (bool, error) {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, v.path, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return false, err
	}
	defer k.Close()
	if v.isSZ {
		if cur, _, err := k.GetStringValue(v.name); err == nil && cur == v.sz {
			return false, nil
		}
		return true, k.SetStringValue(v.name, v.sz)
	}
	if cur, _, err := k.GetIntegerValue(v.name); err == nil && uint32(cur) == v.dword {
		return false, nil
	}
	return true, k.SetDWordValue(v.name, v.dword)
}

func (w *Windows) applyPolicies(s Settings) []string {
	var fixed []string
	want := map[string]bool{}
	for _, v := range policyValues(s) {
		want[v.path+`\`+v.name] = true
		changed, err := ensure(v)
		if err != nil {
			log.Printf("policy %s\\%s: %v", v.path, v.name, err)
			continue
		}
		if changed {
			fixed = append(fixed, "policy "+v.name)
		}
	}
	// Remove values no longer wanted (after an unlocked loosening).
	for _, v := range allPolicyValues() {
		if !want[v.path+`\`+v.name] {
			deleteValue(v)
		}
	}
	return fixed
}

func deleteValue(v regValue) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, v.path, registry.SET_VALUE)
	if err != nil {
		return
	}
	k.DeleteValue(v.name)
	k.Close()
}

func removePolicies() {
	for _, v := range allPolicyValues() {
		deleteValue(v)
	}
}

// Apply implements Platform.
func (w *Windows) Apply(s Settings) []string {
	sig := fmt.Sprintf("%+v", s)
	var fixed []string
	fixed = append(fixed, w.applyAdapterDNS()...)
	fixed = append(fixed, w.applyFirewall(s, sig)...)
	fixed = append(fixed, w.applyPolicies(s)...)
	fixed = append(fixed, applyHosts()...)
	w.mu.Lock()
	first := w.lastSettings == ""
	w.lastSettings = sig
	w.mu.Unlock()
	if first {
		return nil // first pass after start is setup, not tampering
	}
	return fixed
}

// ---------- hosts file ----------

// applyHosts comments out hosts-file lines that point names at public IP
// addresses: such lines skip DNS (and so the filter) entirely.
func applyHosts() []string {
	p := filepath.Join(os.Getenv("SystemRoot"), `System32\drivers\etc\hosts`)
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	out, removed := SanitizeHosts(string(b))
	if len(removed) == 0 {
		return nil
	}
	if err := os.WriteFile(p, []byte(out), 0o644); err != nil {
		return nil
	}
	run(sys32("ipconfig.exe"), "/flushdns")
	var fixed []string
	for _, r := range removed {
		fixed = append(fixed, "hosts file entry disabled: "+r)
	}
	return fixed
}

// ---------- processes ----------

func (w *Windows) KillBlocked(patterns []string) []string {
	if len(patterns) == 0 {
		return nil
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	self := uint32(os.Getpid())
	var killed []string
	for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		if pe.ProcessID == self || pe.ProcessID <= 4 {
			continue
		}
		name := windows.UTF16ToString(pe.ExeFile[:])
		if strings.HasPrefix(strings.ToLower(name), "steadfast") || !MatchProcess(name, patterns) {
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pe.ProcessID)
		if err != nil {
			continue
		}
		if windows.TerminateProcess(h, 1) == nil {
			killed = append(killed, name)
		}
		windows.CloseHandle(h)
	}
	return killed
}

// ---------- hardening ----------

// Admins and users may query and start the services, but not stop,
// reconfigure or delete them. Only SYSTEM (the services themselves) can.
const serviceSDDL = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;CCLCSWLOCRRC;;;AU)"

const (
	// Read & execute for everyone, full control for SYSTEM, and the OWNER RIGHTS
	// ACE stops the file owner from using its implicit right to change the ACL.
	programSDDL = "D:PAI(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;0x1200a9;;;OW)"
	dataSDDL    = "D:PAI(A;OICI;FA;;;SY)(A;OICI;0x100000;;;OW)"
	regSDDL     = "D:PAI(A;CI;KA;;;SY)(A;CI;KR;;;BA)(A;CI;KR;;;BU)(A;CI;KR;;;OW)"
)

func setDACL(name string, objType windows.SE_OBJECT_TYPE, sddl string, ownerSystem bool) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	var owner *windows.SID
	if ownerSystem {
		owner, _ = windows.CreateWellKnownSid(windows.WinLocalSystemSid)
		info |= windows.OWNER_SECURITY_INFORMATION
	}
	return windows.SetNamedSecurityInfo(name, objType, info, owner, nil, dacl, nil)
}

// ProtectService sets the service DACL and crash-restart actions.
func ProtectService(m *mgr.Mgr, name string) error {
	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer s.Close()
	s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 1 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 1 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 3 * time.Second},
	}, 60)
	s.SetRecoveryActionsOnNonCrashFailures(true)
	sd, err := windows.SecurityDescriptorFromString(serviceSDDL)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(s.Handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func ensureSafeBoot(service string) {
	for _, mode := range []string{"Minimal", "Network"} {
		k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\SafeBoot\`+mode+`\`+service, registry.SET_VALUE|registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		if v, _, err := k.GetStringValue(""); err != nil || v != "Service" {
			k.SetStringValue("", "Service")
		}
		k.Close()
	}
}

func removeSafeBoot(service string) {
	for _, mode := range []string{"Minimal", "Network"} {
		registry.DeleteKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\SafeBoot\`+mode+`\`+service)
	}
}

func fileHash(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	io.Copy(h, f)
	return fmt.Sprintf("%x", h.Sum(nil))
}

func copyFile(src, dst string) error {
	os.MkdirAll(filepath.Dir(dst), 0o755)
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	out.Close()
	return os.Rename(tmp, dst)
}

// ServiceSpec describes one of our two services.
type ServiceSpec struct {
	Name, Display, Desc, Exe, Arg string
}

func Specs() []ServiceSpec {
	return []ServiceSpec{
		{FilterService, DisplayName, "Filters adult content and other blocked sites for every app on this PC.", MainExe(), "filter"},
		{GuardService, DisplayName + " Guard", "Keeps the Steadfast web filter running and repairs it if it is tampered with.", GuardExe(), "guard"},
	}
}

// EnsureService installs (if missing) and starts a service. Returns true if it had to act.
//
// Once a service is protected, administrators may only query and start it,
// so existing services are opened with just those rights.
func EnsureService(m *mgr.Mgr, sp ServiceSpec) (bool, error) {
	name, _ := windows.UTF16PtrFromString(sp.Name)
	h, err := windows.OpenService(m.Handle, name, windows.SERVICE_QUERY_STATUS|windows.SERVICE_START)
	if err == windows.ERROR_SERVICE_DOES_NOT_EXIST {
		s, err := m.CreateService(sp.Name, sp.Exe, mgr.Config{
			DisplayName:  sp.Display,
			Description:  sp.Desc,
			StartType:    mgr.StartAutomatic,
			ErrorControl: mgr.ErrorNormal,
		}, "service", sp.Arg)
		if err == windows.ERROR_SERVICE_EXISTS {
			return false, nil // created at the same moment by the other service
		}
		if err != nil {
			return true, fmt.Errorf("create %s: %w", sp.Name, err)
		}
		startErr := s.Start()
		s.Close()
		if err := ProtectService(m, sp.Name); err != nil {
			log.Printf("protect %s: %v", sp.Name, err)
		}
		if startErr != nil {
			return true, fmt.Errorf("start %s: %w", sp.Name, startErr)
		}
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("open %s: %w", sp.Name, err)
	}
	s := &mgr.Service{Name: sp.Name, Handle: h}
	defer s.Close()
	acted := false
	// Only SYSTEM can change the start type; for anyone else this silently does nothing.
	if full, err := m.OpenService(sp.Name); err == nil {
		if c, err := full.Config(); err == nil && c.StartType != mgr.StartAutomatic {
			c.StartType = mgr.StartAutomatic
			full.UpdateConfig(c)
			acted = true
		}
		full.Close()
	}
	st, err := s.Query()
	if err == nil && (st.State == svc.Stopped || st.State == svc.StopPending) {
		if err := s.Start(); err == nil {
			acted = true
		}
	}
	return acted, nil
}

var repairTasks = []struct{ name, sched, exe string }{
	{`Steadfast\Repair at startup`, "ONSTART", "main"},
	{`Steadfast\Repair`, "MINUTE", "guard"},
}

func ensureTasks(force bool) []string {
	var fixed []string
	for _, t := range repairTasks {
		if !force {
			if _, err := run(sys32("schtasks.exe"), "/Query", "/TN", t.name); err == nil {
				continue
			}
		}
		exe := MainExe()
		if t.exe == "guard" {
			exe = GuardExe()
		}
		args := []string{"/Create", "/F", "/TN", t.name, "/RU", "SYSTEM", "/RL", "HIGHEST", "/SC", t.sched, "/TR", `"` + exe + `" repair`}
		if t.sched == "MINUTE" {
			args = append(args, "/MO", "5")
		}
		if out, err := run(sys32("schtasks.exe"), args...); err != nil {
			log.Printf("schtasks: %v %s", err, out)
		} else if !force {
			fixed = append(fixed, "repair task missing: "+t.name)
		}
	}
	return fixed
}

func removeTasks() {
	for _, t := range repairTasks {
		run(sys32("schtasks.exe"), "/Delete", "/F", "/TN", t.name)
	}
	run(sys32("schtasks.exe"), "/Delete", "/F", "/TN", `Steadfast`)
}

// Harden implements Platform. Safe to call often.
func (w *Windows) Harden() []string {
	var fixed []string
	self, _ := os.Executable()
	main, guard := MainExe(), GuardExe()
	// Both program copies must exist.
	for _, p := range []string{main, guard} {
		if _, err := os.Stat(p); err != nil && self != "" {
			if copyFile(self, p) == nil {
				fixed = append(fixed, "restored missing program file "+p)
			}
		}
	}
	m, err := mgr.Connect()
	if err == nil {
		for _, sp := range Specs() {
			if acted, err := EnsureService(m, sp); err != nil {
				log.Print(err)
			} else if acted && !(w.Role == "filter" && sp.Name == FilterService) && !(w.Role == "guard" && sp.Name == GuardService) {
				fixed = append(fixed, "service was stopped or removed: "+sp.Name)
			}
			ProtectService(m, sp.Name)
			ensureSafeBoot(sp.Name)
		}
		m.Disconnect()
	}
	w.mu.Lock()
	doSlow := time.Since(w.lastTaskTime) > time.Minute
	firstSlow := w.lastTaskTime.IsZero()
	if doSlow {
		w.lastTaskTime = time.Now()
	}
	w.mu.Unlock()
	if doSlow {
		fixed = append(fixed, ensureTasks(firstSlow)...)
		if err := setDACL(ProgramDir(), windows.SE_FILE_OBJECT, programSDDL, true); err != nil {
			log.Printf("acl program dir: %v", err)
		}
		if err := setDACL(DataDir(), windows.SE_FILE_OBJECT, dataSDDL, true); err != nil {
			log.Printf("acl data dir: %v", err)
		}
		for _, sp := range Specs() {
			setDACL(`MACHINE\SYSTEM\CurrentControlSet\Services\`+sp.Name, windows.SE_REGISTRY_KEY, regSDDL, true)
		}
	}
	return fixed
}

// ---------- accounts ----------

const adminName = "SteadfastAdmin"

// psQuote quotes a value for a single-quoted PowerShell string.
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func (w *Windows) IsAdminMember(userSID string) bool {
	out, err := powershell(`$g = [ADSI]"WinNT://./$((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[1]),group";` +
		` $g.Invoke('Members') | ForEach-Object { $b = $_.GetType().InvokeMember('objectSid','GetProperty',$null,$_,$null); (New-Object System.Security.Principal.SecurityIdentifier($b,0)).Value }`)
	if err != nil || strings.TrimSpace(out) == "" {
		return true // could not list members: let Remove-LocalGroupMember decide
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.EqualFold(strings.TrimSpace(line), userSID) {
			return true
		}
	}
	return false
}

// Lockdown implements Platform.
func (w *Windows) Lockdown(userSID string) (string, string, error) {
	if strings.HasSuffix(userSID, "-500") {
		return "", "", fmt.Errorf("this is the built-in Administrator account; sign in with your normal account instead")
	}
	if _, err := windows.StringToSid(userSID); err != nil {
		return "", "", fmt.Errorf("bad user SID")
	}
	pw := randomPassword()
	script := `$ErrorActionPreference = 'Stop'
$pw = ConvertTo-SecureString $env:SF_PW -AsPlainText -Force
$u = Get-LocalUser -Name ` + psQuote(adminName) + ` -ErrorAction SilentlyContinue
if ($u) { Set-LocalUser -Name ` + psQuote(adminName) + ` -Password $pw -PasswordNeverExpires $true; Enable-LocalUser -Name ` + psQuote(adminName) + ` }
else { New-LocalUser -Name ` + psQuote(adminName) + ` -Password $pw -PasswordNeverExpires -AccountNeverExpires -Description 'Locked administrator held by Steadfast' | Out-Null }
try { Add-LocalGroupMember -SID 'S-1-5-32-544' -Member ` + psQuote(adminName) + ` } catch { if ($_.FullyQualifiedErrorId -notlike '*MemberExists*') { throw } }
try { Add-LocalGroupMember -SID 'S-1-5-32-545' -Member ` + psQuote(userSID) + ` } catch { }
$k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
New-Item -Path $k -Force | Out-Null
New-ItemProperty -Path $k -Name ` + psQuote(adminName) + ` -Value 0 -PropertyType DWord -Force | Out-Null
Write-Output 'admin-ready'`
	out, err := powershell(script, "SF_PW="+pw)
	if err != nil || !strings.Contains(out, "admin-ready") {
		return "", "", fmt.Errorf("could not create the locked administrator: %v", err)
	}
	return adminName, pw, nil
}

// Demote removes the user from Administrators. Called only after the
// password has been sealed, so there is never a moment with no way back.
func (w *Windows) Demote(userSID string) error {
	_, err := powershell(`$ErrorActionPreference = 'Stop'; Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member ` + psQuote(userSID))
	return err
}

func (w *Windows) RestoreAdmin(userSID, admin string) error {
	if userSID != "" {
		if _, err := powershell(`try { Add-LocalGroupMember -SID 'S-1-5-32-544' -Member ` + psQuote(userSID) + ` -ErrorAction Stop } catch { if ($_.FullyQualifiedErrorId -notlike '*MemberExists*') { throw } }`); err != nil {
			return err
		}
	}
	if admin != "" {
		powershell(`Remove-LocalUser -Name ` + psQuote(admin) + ` -ErrorAction SilentlyContinue; ` +
			`Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList' -Name ` + psQuote(admin) + ` -ErrorAction SilentlyContinue`)
	}
	return nil
}

func randomPassword() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_!@#%+"
	b := make([]byte, 24)
	r := make([]byte, 24)
	rand.Read(r)
	for i := range b {
		b[i] = alphabet[int(r[i])%len(alphabet)]
	}
	// guarantee complexity rules
	return string(b) + "aA7!"
}

// ---------- uninstall ----------

// Uninstall implements Platform. It runs inside the filter service as SYSTEM.
func (w *Windows) Uninstall() error {
	removeTasks()
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	// Guard first, so nothing resurrects the filter.
	if s, err := m.OpenService(GuardService); err == nil {
		s.Control(svc.Stop)
		s.Delete()
		s.Close()
	}
	// The guard does not accept stop requests; end its process.
	killByPath(GuardExe())
	removeFirewall()
	removePolicies()
	restoreAdapterDNS()
	for _, sp := range Specs() {
		removeSafeBoot(sp.Name)
		setDACL(`MACHINE\SYSTEM\CurrentControlSet\Services\`+sp.Name, windows.SE_REGISTRY_KEY,
			"D:(A;CI;KA;;;SY)(A;CI;KA;;;BA)(A;CI;KR;;;BU)", false)
	}
	setDACL(ProgramDir(), windows.SE_FILE_OBJECT, "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)", false)
	setDACL(DataDir(), windows.SE_FILE_OBJECT, "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", false)
	if s, err := m.OpenService(FilterService); err == nil {
		s.Delete() // removed when this process exits
		s.Close()
	}
	// Delete the files a few seconds after we exit.
	cmd := exec.Command(sys32("cmd.exe"))
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000 | 0x00000008, // CREATE_NO_WINDOW | DETACHED_PROCESS
		CmdLine:       `cmd.exe /c ping -n 6 127.0.0.1 >nul & rmdir /s /q "` + ProgramDir() + `" & rmdir /s /q "` + DataDir() + `"`,
	}
	cmd.Start()
	return nil
}

func killByPath(path string) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	base := strings.ToLower(filepath.Base(path))
	for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		if strings.ToLower(windows.UTF16ToString(pe.ExeFile[:])) == base && pe.ProcessID != uint32(os.Getpid()) {
			if h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pe.ProcessID); err == nil {
				windows.TerminateProcess(h, 0)
				windows.CloseHandle(h)
			}
		}
	}
}

// SameFile reports whether two files have identical contents.
func SameFile(a, b string) bool {
	ha, hb := fileHash(a), fileHash(b)
	return ha != "" && ha == hb
}

// ConsoleUser implements Platform.
func (w *Windows) ConsoleUser() (string, string, error) {
	sess := windows.WTSGetActiveConsoleSessionId()
	if sess == 0xFFFFFFFF {
		return "", "", fmt.Errorf("nobody is signed in at the screen")
	}
	var tok windows.Token
	if err := windows.WTSQueryUserToken(sess, &tok); err != nil {
		return "", "", fmt.Errorf("WTSQueryUserToken: %w", err)
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", "", err
	}
	sid := tu.User.Sid.String()
	acct, dom, _, err := tu.User.Sid.LookupAccount("")
	if err != nil {
		return sid, sid, nil
	}
	return sid, dom + `\` + acct, nil
}

// FlushOSCache implements Platform.
func (w *Windows) FlushOSCache() { run(sys32("ipconfig.exe"), "/flushdns") }
