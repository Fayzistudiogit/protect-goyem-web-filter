//go:build windows

package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"steadfast/internal/enforce"
	"steadfast/internal/service"
)

func setupLog(name string) {
	dir := enforce.DataDir()
	os.MkdirAll(dir, 0o700)
	p := filepath.Join(dir, name+".log")
	if fi, err := os.Stat(p); err == nil && fi.Size() > 5<<20 {
		os.Remove(p + ".1")
		os.Rename(p, p+".1")
	}
	if f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		log.SetOutput(f)
	}
}

type handler struct{ role string }

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.run(ctx) }()
	// No AcceptStop: the filter cannot be stopped from Services or `sc stop`.
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptShutdown}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				st <- c.CurrentStatus
			case svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(10 * time.Second):
				}
				return false, 0
			}
		case err := <-done:
			cancel()
			if err != nil {
				log.Printf("%s stopped: %v", h.role, err)
				return true, 1 // non-zero: the service manager restarts us
			}
			return false, 0
		}
	}
}

func (h *handler) run(ctx context.Context) error {
	if h.role == "guard" {
		return runGuard(ctx)
	}
	app := &service.App{DataDir: enforce.DataDir(), Platform: enforce.NewWindows("filter"), WebAddr: enforce.DashboardAddr}
	if err := app.Start(ctx); err != nil {
		return err
	}
	app.Run(ctx)
	if ctx.Err() == nil {
		return nil // uninstalled
	}
	return nil
}

func runGuard(ctx context.Context) error {
	p := enforce.NewWindows("guard")
	fails := 0
	for {
		for _, f := range p.Harden() {
			log.Printf("guard repaired: %s", f)
			apiCall("POST", "/api/tamper", map[string]string{"what": f})
		}
		if running() {
			fails = 0
		} else if fails++; fails >= 8 {
			// Filter is installed but not answering: end it so the service manager restarts it.
			log.Print("guard: filter not answering, restarting it")
			restartFilter()
			fails = 0
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(5 * time.Second):
		}
	}
}

func restartFilter() {
	m, err := mgr.Connect()
	if err != nil {
		return
	}
	defer m.Disconnect()
	s, err := m.OpenService(enforce.FilterService)
	if err != nil {
		return
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil || st.ProcessId == 0 {
		s.Start()
		return
	}
	if h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, st.ProcessId); err == nil {
		windows.TerminateProcess(h, 1)
		windows.CloseHandle(h)
	}
}

func runService(role string) {
	if role != "filter" && role != "guard" {
		role = "filter"
	}
	setupLog("service-" + role)
	name := enforce.FilterService
	if role == "guard" {
		name = enforce.GuardService
	}
	log.Printf("%s %s starting", name, service.Version)
	if err := svc.Run(name, &handler{role: role}); err != nil {
		log.Printf("svc.Run: %v", err)
		os.Exit(1)
	}
}

func repair() {
	setupLog("repair")
	for _, f := range enforce.NewWindows("repair").Harden() {
		log.Printf("repair: %s", f)
	}
}

func isElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func relaunchElevated(arg string) {
	exe, _ := os.Executable()
	verb, _ := syscall.UTF16PtrFromString("runas")
	file, _ := syscall.UTF16PtrFromString(exe)
	params, _ := syscall.UTF16PtrFromString(arg)
	if err := windows.ShellExecute(0, verb, file, params, nil, windows.SW_SHOWNORMAL); err != nil {
		fmt.Println("Could not get administrator rights:", err)
		os.Exit(1)
	}
}

func openBrowser() {
	// explorer.exe opens the URL in the signed-in user's default browser,
	// without carrying over administrator rights.
	exec.Command(filepath.Join(os.Getenv("SystemRoot"), "explorer.exe"), dashboard).Start()
}

func pauseBeforeExit() {
	if os.Getenv("CI") != "" || os.Getenv("STEADFAST_NONINTERACTIVE") != "" {
		return
	}
	fmt.Print("\nPress Enter to close this window.")
	ch := make(chan struct{})
	go func() { bufio.NewReader(os.Stdin).ReadString('\n'); close(ch) }()
	select {
	case <-ch:
	case <-time.After(2 * time.Minute):
	}
}

func installed() bool {
	_, err := os.Stat(enforce.MainExe())
	return err == nil
}

func install() {
	if !isElevated() {
		fmt.Println("Asking Windows for administrator rights...")
		relaunchElevated("install")
		return
	}
	defer pauseBeforeExit()
	if running() {
		fmt.Println("Steadfast is already installed and running.")
		openBrowser()
		return
	}
	self, err := os.Executable()
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Println("Installing Steadfast", service.Version)
	for _, dst := range []string{enforce.MainExe(), enforce.GuardExe()} {
		if strings.EqualFold(self, dst) {
			continue
		}
		if err := copyFile(self, dst); err != nil {
			fmt.Println("  could not copy to", dst+":", err)
			fmt.Println("  (if Steadfast was installed before, unlock and uninstall it first)")
			return
		}
		fmt.Println("  copied to", dst)
	}
	m, err := mgr.Connect()
	if err != nil {
		fmt.Println("service manager:", err)
		return
	}
	defer m.Disconnect()
	for _, sp := range enforce.Specs() {
		if _, err := enforce.EnsureService(m, sp); err != nil {
			fmt.Println(" ", err)
			return
		}
		fmt.Println("  started", sp.Name)
	}
	fmt.Print("  loading blocklists")
	for i := 0; i < 60 && !running(); i++ {
		fmt.Print(".")
		time.Sleep(time.Second)
	}
	fmt.Println()
	if !running() {
		fmt.Println("The filter did not start. Look at", filepath.Join(enforce.DataDir(), "service-filter.log"))
		return
	}
	fmt.Println(`
Steadfast is on. Every app on this PC now uses the filter.

Finish setup in the dashboard that just opened (within 60 minutes):
  - choose how strict it should be,
  - let your accountability partner set the unlock password,
  - optionally lock your Windows admin rights away.

Dashboard: ` + dashboard)
	openBrowser()
}

func openOrInstall() {
	if running() {
		openBrowser()
		return
	}
	if installed() {
		fmt.Println("Steadfast is installed but the dashboard is not answering yet. Try again in a minute.")
		pauseBeforeExit()
		return
	}
	fmt.Print("Steadfast is not installed on this PC. Install it now? [Y/n] ")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if a := strings.TrimSpace(strings.ToLower(line)); a == "" || a == "y" || a == "yes" {
		install()
	}
}

func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
