// Package service runs the filter: DNS server, enforcement loops, lock
// state and the local dashboard.
package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"steadfast/assets"
	"steadfast/internal/blocklist"
	"steadfast/internal/config"
	"steadfast/internal/enforce"
	"steadfast/internal/lock"
	"steadfast/internal/resolver"
)

// Version is set at build time with -ldflags "-X steadfast/internal/service.Version=..."
var Version = "1.0.0"

// App is the running filter.
type App struct {
	DataDir  string
	Platform enforce.Platform
	WebAddr  string

	mu     sync.Mutex
	cfg    *config.Config
	lock   *lock.Manager
	dns    *resolver.Server
	pool   *resolver.Pool
	upd    *resolver.Updater
	counts map[string]int

	applyNow     chan struct{}
	uninstalling atomic.Bool
	exit         chan struct{}
}

func (a *App) cfgPath() string   { return filepath.Join(a.DataDir, "config.json") }
func (a *App) statePath() string { return filepath.Join(a.DataDir, "state.json") }

// Config returns a copy of the current config.
func (a *App) Config() *config.Config {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg.Clone()
}

// Start loads everything and starts the servers. Run blocks afterwards.
func (a *App) Start(ctx context.Context) error {
	if err := os.MkdirAll(a.DataDir, 0o700); err != nil {
		return err
	}
	a.applyNow = make(chan struct{}, 1)
	a.exit = make(chan struct{})
	cfg, err := config.Load(a.cfgPath())
	if err != nil {
		// A corrupt or tampered config must never mean "no filtering".
		log.Printf("config: %v; using defaults", err)
		cfg = config.Default()
	}
	cfg.Clean()
	a.cfg = cfg
	if err := cfg.Save(a.cfgPath()); err != nil {
		log.Printf("save config: %v", err)
	}

	a.lock, err = lock.Open(a.statePath())
	if err != nil {
		log.Printf("state: %v; starting fresh but locked", err)
		a.lock, _ = lock.Open(filepath.Join(a.DataDir, "state.recovered.json"))
		a.lock.FinishSetup()
	}

	t0 := time.Now()
	b := blocklist.NewBuilder()
	a.counts, err = b.LoadFS(assets.Lists, "lists")
	if err != nil {
		return fmt.Errorf("blocklists: %w", err)
	}
	base := b.Build()
	log.Printf("loaded %d domains in %s", base.Len(), time.Since(t0).Round(time.Millisecond))

	a.pool = resolver.NewPool(resolver.DefaultUpstreams(), a.lock.SetTrustedTime)
	a.dns = resolver.NewServer(resolver.Compile(cfg), base, a.pool, a.clock, filepath.Join(a.DataDir, "blocked.log"))

	if err := a.dns.ListenAndServe(ctx, a.Platform.DNSListen()); err != nil {
		log.Printf("dns listen: %v (will retry)", err)
		go a.retryListen(ctx)
	}
	a.upd = resolver.NewUpdater(filepath.Join(a.DataDir, "lists"), a.dns, a.Config)
	go a.upd.Run(ctx)
	go a.serveWeb(ctx)
	go a.syncTrustedTime(ctx)
	return nil
}

func (a *App) retryListen(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
		if err := a.dns.ListenAndServe(ctx, a.Platform.DNSListen()); err == nil {
			log.Print("dns: listening")
			return
		}
	}
}

// syncTrustedTime makes a DoH query every few minutes so the lock always
// has a fresh, TLS-verified time reading.
func (a *App) syncTrustedTime(ctx context.Context) {
	for {
		q := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
		q = append(q, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1)
		qctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		a.pool.Exchange(qctx, q)
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Minute):
		}
	}
}

func (a *App) clock() resolver.Clock {
	now, _ := a.lock.Now()
	return resolver.Clock{Paused: a.lock.Paused(), Focus: a.lock.Focus(), Now: now.Local()}
}

func (a *App) settings() enforce.Settings {
	return enforce.FromConfig(a.Config(), resolver.FamilyResolvers)
}

func (a *App) tamper(what string) {
	log.Printf("TAMPER: %s", what)
	a.lock.RecordTamper(what)
}

// Run is the main loop. It returns when ctx is done or after uninstall.
func (a *App) Run(ctx context.Context) {
	last := time.Now()
	tick := time.NewTicker(1 * time.Second)
	defer tick.Stop()
	var n int
	a.enforce(true)
	for {
		select {
		case <-ctx.Done():
			a.saveAll()
			return
		case <-a.exit:
			return
		case <-a.applyNow:
			a.enforce(false)
		case <-tick.C:
		}
		if a.uninstalling.Load() {
			continue
		}
		now := time.Now()
		dt := now.Sub(last) // monotonic
		last = now
		wasPaused, wasFocus := a.lock.Paused(), a.lock.Focus()
		a.lock.Tick(dt)
		if wasPaused != a.lock.Paused() || wasFocus != a.lock.Focus() {
			a.policyChanged()
		}
		n++
		cfg := a.Config()
		if n%3 == 0 && cfg.BlockVPN && !a.lock.Paused() {
			for _, name := range a.Platform.KillBlocked(cfg.BlockedProcesses) {
				a.tamper("closed blocked program " + name)
			}
		}
		if n%15 == 0 {
			a.enforce(false)
		}
		if n%10 == 0 {
			for _, f := range a.Platform.Harden() {
				a.tamper(f)
			}
		}
		if n%30 == 0 {
			a.saveAll()
		}
	}
}

func (a *App) enforce(first bool) {
	for _, f := range a.Platform.Apply(a.settings()) {
		if !first {
			a.tamper(f)
		}
	}
}

func (a *App) saveAll() {
	if err := a.lock.Save(config.WriteFileAtomic); err != nil {
		log.Printf("save state: %v", err)
	}
	// Rewrite the config if someone edited the file behind our back.
	a.mu.Lock()
	want, _ := json.MarshalIndent(a.cfg, "", "  ")
	a.mu.Unlock()
	if have, err := os.ReadFile(a.cfgPath()); err != nil || !bytes.Equal(have, want) {
		if err == nil {
			a.tamper("config file was edited outside the dashboard; restored")
		}
		config.WriteFileAtomic(a.cfgPath(), want)
	}
}

func (a *App) policyChanged() {
	a.dns.FlushCache()
	a.Platform.FlushOSCache()
}

func (a *App) kick() {
	select {
	case a.applyNow <- struct{}{}:
	default:
	}
}

// ---------- operations used by the dashboard ----------

// LoosenError explains why a change needs unlocking.
type LoosenError struct{ Reasons []string }

func (e *LoosenError) Error() string {
	return "this change loosens protection, so it needs an unlock first: " + strings.Join(e.Reasons, "; ")
}

// UpdateConfig applies a new config, enforcing the ratchet.
func (a *App) UpdateConfig(next *config.Config) error {
	next.Clean()
	a.mu.Lock()
	prev := a.cfg
	if r := config.Loosens(prev, next); len(r) > 0 && !a.lock.Unlocked() {
		a.mu.Unlock()
		return &LoosenError{Reasons: r}
	}
	next.Version = prev.Version
	a.cfg = next
	a.mu.Unlock()
	if err := next.Save(a.cfgPath()); err != nil {
		log.Printf("save config: %v", err)
	}
	a.dns.SetPolicy(resolver.Compile(next))
	a.policyChanged()
	a.kick()
	return nil
}

// Uninstall removes the filter. Only allowed while unlocked.
func (a *App) Uninstall() error {
	if !a.lock.Unlocked() {
		return lock.ErrLocked
	}
	if !a.uninstalling.CompareAndSwap(false, true) {
		return errors.New("already uninstalling")
	}
	st := a.lock.Status(a.Config().TimeLockHours)
	if st.DemotedUser != "" {
		if err := a.Platform.RestoreAdmin(st.DemotedUser, st.AdminUser); err != nil {
			a.uninstalling.Store(false)
			return fmt.Errorf("could not give your admin rights back, uninstall stopped: %w", err)
		}
		a.lock.ClearAdmin()
	}
	if err := a.Platform.Uninstall(); err != nil {
		a.uninstalling.Store(false)
		return err
	}
	go func() {
		time.Sleep(1500 * time.Millisecond) // let the HTTP reply go out
		close(a.exit)                       // Run returns; the service reports "stopped" and is deleted
		time.Sleep(15 * time.Second)
		os.Exit(0)
	}()
	return nil
}

// Lockdown demotes the signed-in user and seals a random admin password.
func (a *App) Lockdown() (string, error) {
	st := a.lock.Status(0)
	if st.AdminUser != "" {
		return "", errors.New("your admin rights are already locked away")
	}
	sid, name, err := a.Platform.ConsoleUser()
	if err != nil {
		return "", err
	}
	if !a.Platform.IsAdminMember(sid) {
		return "", fmt.Errorf("%s is already a standard user", name)
	}
	admin, pw, err := a.Platform.Lockdown(sid)
	if err != nil {
		return "", err
	}
	if err := a.lock.SealAdmin(admin, sid, pw); err != nil {
		return "", err
	}
	// Persist the sealed password before demoting, so there is always a way back.
	if err := a.lock.Save(config.WriteFileAtomic); err != nil {
		return "", fmt.Errorf("could not save the sealed password, nothing changed: %w", err)
	}
	if err := a.Platform.Demote(sid); err != nil {
		return "", fmt.Errorf("created %s but could not remove your admin rights: %w", admin, err)
	}
	return name, nil
}

// RestoreAdmin gives the demoted user their admin rights back (unlocked only).
func (a *App) RestoreAdmin() error {
	if !a.lock.Unlocked() {
		return lock.ErrLocked
	}
	st := a.lock.Status(0)
	if st.DemotedUser == "" {
		return errors.New("no account was locked down")
	}
	if err := a.Platform.RestoreAdmin(st.DemotedUser, st.AdminUser); err != nil {
		return err
	}
	a.lock.ClearAdmin()
	a.lock.Save(config.WriteFileAtomic)
	return nil
}
