package lock

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPartnerFlow(t *testing.T) {
	m, err := Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetPartner("Sam", "short"); err != ErrShort {
		t.Fatalf("short password accepted")
	}
	if err := m.SetPartner("Sam", "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	m.FinishSetup()
	if err := m.SetPartner("Me", "my own password"); err != ErrLocked {
		t.Fatalf("partner change while locked: %v", err)
	}
	if err := m.Pause(time.Hour); err != ErrLocked {
		t.Fatal("pause while locked")
	}
	for i := 0; i < freeAttempts; i++ {
		if err := m.UnlockWithPartner("guess"); err != ErrWrongPassword {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if err := m.UnlockWithPartner("correct horse battery"); err == nil {
		t.Fatal("lockout not enforced")
	}
	m.Tick(2 * time.Minute)
	if err := m.UnlockWithPartner("correct horse battery"); err != nil {
		t.Fatal(err)
	}
	if !m.Unlocked() {
		t.Fatal("should be unlocked")
	}
	m.Tick(UnlockWindow + time.Second)
	if m.Unlocked() {
		t.Fatal("unlock window should expire")
	}
}

func TestTimeLock(t *testing.T) {
	m, _ := Open(filepath.Join(t.TempDir(), "state.json"))
	m.FinishSetup()
	m.RequestUnlock(72)
	if err := m.ClaimUnlock(72); err != ErrNotReady {
		t.Fatalf("claimed early: %v", err)
	}
	m.Tick(71 * time.Hour)
	if err := m.ClaimUnlock(72); err != ErrNotReady {
		t.Fatal("claimed at 71h")
	}
	// Raising the configured delay extends a pending request.
	m.Tick(2 * time.Hour)
	if err := m.ClaimUnlock(96); err != ErrNotReady {
		t.Fatal("longer configured delay ignored")
	}
	if err := m.ClaimUnlock(72); err != nil {
		t.Fatal(err)
	}
	if !m.Unlocked() {
		t.Fatal("not unlocked")
	}
}

func TestTrustedTimeCountsPowerOff(t *testing.T) {
	m, _ := Open(filepath.Join(t.TempDir(), "state.json"))
	m.SetTrustedTime(time.Now())
	m.RequestUnlock(24)
	// Simulate: the network now reports 25 hours later (PC was off).
	m.SetTrustedTime(time.Now().Add(25 * time.Hour))
	if err := m.ClaimUnlock(24); err != nil {
		t.Fatalf("trusted elapsed time should count: %v", err)
	}
}

func TestSystemClockIgnored(t *testing.T) {
	// Without trusted time, only monotonic ticks count; the wall clock is never read.
	m, _ := Open(filepath.Join(t.TempDir(), "state.json"))
	m.RequestUnlock(24)
	if err := m.ClaimUnlock(24); err != ErrNotReady {
		t.Fatal("should not be ready")
	}
}

func TestRestartRelocks(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	m, _ := Open(p)
	m.SetPartner("", "partner-password")
	m.FinishSetup()
	m.UnlockWithPartner("partner-password")
	m.Pause(time.Hour)
	m.StartFocus(time.Hour)
	if err := m.Save(func(path string, b []byte) error { return writeFile(path, b) }); err != nil {
		t.Fatal(err)
	}
	m2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if m2.Unlocked() || m2.Paused() || !m2.Focus() {
		t.Fatal("restart must re-lock and un-pause but keep focus")
	}
}

func writeFile(path string, b []byte) error { return os.WriteFile(path, b, 0o600) }

func TestSetupWindowCloses(t *testing.T) {
	m, _ := Open(filepath.Join(t.TempDir(), "state.json"))
	if !m.Unlocked() {
		t.Fatal("setup should start unlocked")
	}
	m.Tick(SetupWindow + time.Second)
	if m.Unlocked() || !m.SetupDone() {
		t.Fatal("setup window should close by itself")
	}
}
