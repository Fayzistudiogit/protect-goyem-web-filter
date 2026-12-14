// Package lock decides when protection may be loosened.
//
// There are two ways to unlock:
//   - an accountability partner's password (set by the partner, never known to you), or
//   - the time lock: ask to unlock, then wait the full delay (72 h by default).
//
// All countdowns are measured with the monotonic clock and, when available,
// cross-checked with a trusted network time (the Date header of the TLS
// protected DNS-over-HTTPS upstream). Changing the Windows clock does not
// make anything expire sooner.
package lock

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"sync"
	"time"
)

const (
	UnlockWindow   = 30 * time.Minute
	SetupWindow    = 60 * time.Minute // settings are open for this long after install
	MaxPause       = 24 * time.Hour
	MaxFocus       = 7 * 24 * time.Hour
	pbkdf2Iter     = 600_000
	freeAttempts   = 5
	MinPasswordLen = 8
)

var (
	ErrLocked        = errors.New("protection is locked: unlock first")
	ErrWrongPassword = errors.New("wrong password")
	ErrNoPartner     = errors.New("no partner password is set")
	ErrNotReady      = errors.New("the time lock has not finished yet")
	ErrNoRequest     = errors.New("no unlock request is pending")
	ErrShort         = fmt.Errorf("password must be at least %d characters", MinPasswordLen)
)

// Request is a pending time-lock unlock request.
type Request struct {
	RequestedTrusted int64   `json:"requestedTrusted"` // unix seconds of trusted time, 0 if unknown
	ElapsedSec       float64 `json:"elapsedSec"`       // monotonic seconds the computer has been on since the request
	DelayHours       int     `json:"delayHours"`
}

// State is persisted between restarts.
type State struct {
	SetupDone    bool     `json:"setupDone"`
	SetupSec     float64  `json:"setupSec"` // first-run setup window left
	PartnerSalt  string   `json:"partnerSalt,omitempty"`
	PartnerHash  string   `json:"partnerHash,omitempty"`
	PartnerIters int      `json:"partnerIters,omitempty"`
	PartnerName  string   `json:"partnerName,omitempty"`
	Request      *Request `json:"request,omitempty"`
	UnlockedSec  float64  `json:"unlockedSec"`
	PausedSec    float64  `json:"pausedSec"`
	FocusSec     float64  `json:"focusSec"`
	Failed       int      `json:"failed"`
	LockoutSec   float64  `json:"lockoutSec"`
	AdminUser    string   `json:"adminUser,omitempty"`
	AdminSealed  string   `json:"adminSealed,omitempty"`
	DemotedUser  string   `json:"demotedUser,omitempty"`
	InstalledAt  int64    `json:"installedAt"`
	TamperEvents []string `json:"tamperEvents,omitempty"`
}

// Manager guards State.
type Manager struct {
	mu            sync.Mutex
	s             State
	path          string
	dirty         bool
	trustedOffset time.Duration
	trustedAt     time.Time // monotonic reading when offset was last confirmed
	trustedOK     bool
}

// Open loads state from path (missing file = fresh state).
func Open(path string) (*Manager, error) {
	m := &Manager{path: path}
	b, err := os.ReadFile(path)
	switch {
	case os.IsNotExist(err):
		m.s.InstalledAt = time.Now().Unix()
		m.s.SetupSec = SetupWindow.Seconds()
		m.dirty = true
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, &m.s); err != nil {
			return nil, fmt.Errorf("state %s: %w", path, err)
		}
	}
	// A restart always re-locks and ends any pause.
	m.s.UnlockedSec = 0
	m.s.PausedSec = 0
	return m, nil
}

// Save writes state if it changed.
func (m *Manager) Save(write func(path string, data []byte) error) error {
	m.mu.Lock()
	if !m.dirty {
		m.mu.Unlock()
		return nil
	}
	b, err := json.MarshalIndent(&m.s, "", "  ")
	m.dirty = false
	m.mu.Unlock()
	if err != nil {
		return err
	}
	return write(m.path, b)
}

// Tick advances all countdowns by dt of monotonic time.
func (m *Manager) Tick(dt time.Duration) {
	if dt <= 0 {
		return
	}
	sec := dt.Seconds()
	m.mu.Lock()
	defer m.mu.Unlock()
	dec := func(v *float64) {
		if *v > 0 {
			*v = math.Max(0, *v-sec)
			m.dirty = true
		}
	}
	dec(&m.s.UnlockedSec)
	dec(&m.s.PausedSec)
	dec(&m.s.FocusSec)
	dec(&m.s.LockoutSec)
	if !m.s.SetupDone {
		m.s.SetupSec -= sec
		if m.s.SetupSec <= 0 {
			m.s.SetupDone = true // setup window closed by itself
		}
		m.dirty = true
	}
	if m.s.Request != nil {
		m.s.Request.ElapsedSec += sec
		if m.s.Request.RequestedTrusted == 0 {
			if now, ok := m.trustedNowLocked(); ok {
				// Back-date using elapsed so the trusted path is consistent.
				m.s.Request.RequestedTrusted = now.Add(-time.Duration(m.s.Request.ElapsedSec * float64(time.Second))).Unix()
			}
		}
		m.dirty = true
	}
}

// SetTrustedTime records a time reading from a trusted (TLS-verified) server.
func (m *Manager) SetTrustedTime(t time.Time) {
	if t.IsZero() {
		return
	}
	m.mu.Lock()
	m.trustedOffset = time.Until(t) // t - now
	m.trustedAt = time.Now()
	m.trustedOK = true
	m.mu.Unlock()
}

func (m *Manager) trustedNowLocked() (time.Time, bool) {
	if !m.trustedOK {
		return time.Time{}, false
	}
	// trustedAt carries a monotonic reading, so time.Since is immune to clock changes.
	return m.trustedAt.Add(m.trustedOffset).Add(time.Since(m.trustedAt)), true
}

// Now returns the best estimate of real time: trusted network time when
// known, otherwise the system clock.
func (m *Manager) Now() (time.Time, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if t, ok := m.trustedNowLocked(); ok {
		return t, true
	}
	return time.Now(), false
}

// ---------- status ----------

type Status struct {
	SetupDone         bool    `json:"setupDone"`
	SetupSec          float64 `json:"setupSec"`
	Unlocked          bool    `json:"unlocked"`
	UnlockedSec       float64 `json:"unlockedSec"`
	HasPartner        bool    `json:"hasPartner"`
	PartnerName       string  `json:"partnerName,omitempty"`
	RequestPending    bool    `json:"requestPending"`
	RequestRemainSec  float64 `json:"requestRemainSec"`
	RequestReady      bool    `json:"requestReady"`
	RequestDelayHours int     `json:"requestDelayHours"`
	PausedSec         float64 `json:"pausedSec"`
	FocusSec          float64 `json:"focusSec"`
	LockoutSec        float64 `json:"lockoutSec"`
	TrustedTime       bool    `json:"trustedTime"`
	AdminUser         string  `json:"adminUser,omitempty"`
	DemotedUser       string  `json:"demotedUser,omitempty"`
	InstalledAt       int64   `json:"installedAt"`
	TamperEvents      int     `json:"tamperEvents"`
}

// Status returns a snapshot. delayHours is the configured time lock.
func (m *Manager) Status(delayHours int) Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Status{
		SetupDone:    m.s.SetupDone,
		Unlocked:     m.unlockedLocked(),
		SetupSec:     m.s.SetupSec,
		UnlockedSec:  m.s.UnlockedSec,
		HasPartner:   m.s.PartnerHash != "",
		PartnerName:  m.s.PartnerName,
		PausedSec:    m.s.PausedSec,
		FocusSec:     m.s.FocusSec,
		LockoutSec:   m.s.LockoutSec,
		TrustedTime:  m.trustedOK,
		AdminUser:    m.s.AdminUser,
		DemotedUser:  m.s.DemotedUser,
		InstalledAt:  m.s.InstalledAt,
		TamperEvents: len(m.s.TamperEvents),
	}
	if r := m.s.Request; r != nil {
		st.RequestPending = true
		remain := m.remainLocked(delayHours)
		st.RequestRemainSec = remain.Seconds()
		st.RequestReady = remain <= 0
		st.RequestDelayHours = effectiveDelay(r, delayHours)
	}
	return st
}

func effectiveDelay(r *Request, cfgHours int) int {
	if cfgHours > r.DelayHours {
		return cfgHours
	}
	return r.DelayHours
}

func (m *Manager) remainLocked(cfgHours int) time.Duration {
	r := m.s.Request
	delay := time.Duration(effectiveDelay(r, cfgHours)) * time.Hour
	elapsed := time.Duration(r.ElapsedSec * float64(time.Second))
	if now, ok := m.trustedNowLocked(); ok && r.RequestedTrusted > 0 {
		if wall := now.Sub(time.Unix(r.RequestedTrusted, 0)); wall > elapsed {
			elapsed = wall // time while the PC was off counts, if the network confirms it
		}
	}
	return delay - elapsed
}

func (m *Manager) unlockedLocked() bool { return m.s.UnlockedSec > 0 || !m.s.SetupDone }

// Unlocked reports whether loosening changes are currently allowed
// (inside the unlock window, or during first-run setup).
func (m *Manager) Unlocked() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.unlockedLocked()
}

// Paused reports whether filtering is paused.
func (m *Manager) Paused() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.s.PausedSec > 0
}

// Focus reports whether focus mode is active.
func (m *Manager) Focus() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.s.FocusSec > 0
}

// SetupDone reports whether first-run setup has been finalised.
func (m *Manager) SetupDone() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.s.SetupDone
}

// ---------- partner password ----------

func hashPassword(pw string, salt []byte, iters int) ([]byte, error) {
	return pbkdf2.Key(sha256.New, pw, salt, iters, 32)
}

// SetPartner sets the partner password. Allowed during first-run setup or
// while unlocked.
func (m *Manager) SetPartner(name, pw string) error {
	if len(pw) < MinPasswordLen {
		return ErrShort
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	h, err := hashPassword(pw, salt, pbkdf2Iter)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.unlockedLocked() {
		return ErrLocked
	}
	m.s.PartnerSalt = base64.StdEncoding.EncodeToString(salt)
	m.s.PartnerHash = base64.StdEncoding.EncodeToString(h)
	m.s.PartnerIters = pbkdf2Iter
	m.s.PartnerName = name
	m.dirty = true
	return nil
}

// RemovePartner deletes the partner password (unlocked only).
func (m *Manager) RemovePartner() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.unlockedLocked() {
		return ErrLocked
	}
	m.s.PartnerSalt, m.s.PartnerHash, m.s.PartnerName = "", "", ""
	m.dirty = true
	return nil
}

// UnlockWithPartner opens the unlock window if pw matches.
func (m *Manager) UnlockWithPartner(pw string) error {
	m.mu.Lock()
	if m.s.PartnerHash == "" {
		m.mu.Unlock()
		return ErrNoPartner
	}
	if m.s.LockoutSec > 0 {
		wait := time.Duration(m.s.LockoutSec) * time.Second
		m.mu.Unlock()
		return fmt.Errorf("too many wrong attempts: try again in %s", wait.Round(time.Second))
	}
	salt, _ := base64.StdEncoding.DecodeString(m.s.PartnerSalt)
	want, _ := base64.StdEncoding.DecodeString(m.s.PartnerHash)
	iters := m.s.PartnerIters
	m.mu.Unlock()

	got, err := hashPassword(pw, salt, iters)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dirty = true
	if subtle.ConstantTimeCompare(got, want) != 1 {
		m.s.Failed++
		if m.s.Failed >= freeAttempts {
			mins := math.Pow(2, float64(m.s.Failed-freeAttempts))
			m.s.LockoutSec = math.Min(mins*60, 24*3600)
		}
		return ErrWrongPassword
	}
	m.s.Failed = 0
	m.s.LockoutSec = 0
	m.s.UnlockedSec = UnlockWindow.Seconds()
	m.s.Request = nil
	return nil
}

// ---------- time lock ----------

// RequestUnlock starts the time-lock countdown (no-op if one is pending).
func (m *Manager) RequestUnlock(delayHours int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.s.Request != nil {
		return
	}
	r := &Request{DelayHours: delayHours}
	if now, ok := m.trustedNowLocked(); ok {
		r.RequestedTrusted = now.Unix()
	}
	m.s.Request = r
	m.dirty = true
}

// CancelRequest cancels a pending request (always allowed: it is stricter).
func (m *Manager) CancelRequest() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.s.Request != nil {
		m.s.Request = nil
		m.dirty = true
	}
}

// ClaimUnlock opens the unlock window once the countdown has finished.
func (m *Manager) ClaimUnlock(cfgHours int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.s.Request == nil {
		return ErrNoRequest
	}
	if m.remainLocked(cfgHours) > 0 {
		return ErrNotReady
	}
	m.s.Request = nil
	m.s.UnlockedSec = UnlockWindow.Seconds()
	m.dirty = true
	return nil
}

// Relock ends the unlock window immediately.
func (m *Manager) Relock() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.s.UnlockedSec = 0
	m.s.PausedSec = 0
	m.dirty = true
}

// FinishSetup closes first-run setup. After this, the partner password can
// only be changed while unlocked.
func (m *Manager) FinishSetup() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.s.SetupDone = true
	m.dirty = true
}

// ---------- pause & focus ----------

// Pause turns filtering off for d (unlocked only).
func (m *Manager) Pause(d time.Duration) error {
	if d > MaxPause {
		d = MaxPause
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.unlockedLocked() {
		return ErrLocked
	}
	m.s.PausedSec = d.Seconds()
	m.dirty = true
	return nil
}

// Resume ends a pause (always allowed).
func (m *Manager) Resume() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.s.PausedSec = 0
	m.dirty = true
}

// StartFocus starts or extends focus mode (always allowed).
func (m *Manager) StartFocus(d time.Duration) {
	if d > MaxFocus {
		d = MaxFocus
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if d.Seconds() > m.s.FocusSec {
		m.s.FocusSec = d.Seconds()
		m.dirty = true
	}
}

// StopFocus ends focus mode early (unlocked only).
func (m *Manager) StopFocus() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.unlockedLocked() {
		return ErrLocked
	}
	m.s.FocusSec = 0
	m.dirty = true
	return nil
}

// ---------- sealed admin password ----------

// SealAdmin stores the password of the locked-away administrator account.
func (m *Manager) SealAdmin(user, demoted, pw string) error {
	sealed, err := seal([]byte(pw))
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.s.AdminUser = user
	m.s.DemotedUser = demoted
	m.s.AdminSealed = base64.StdEncoding.EncodeToString(sealed)
	m.dirty = true
	return nil
}

// RevealAdmin returns the admin password (unlocked only).
func (m *Manager) RevealAdmin() (user, pw string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.s.AdminSealed == "" {
		return "", "", errors.New("no locked administrator account")
	}
	if !m.unlockedLocked() {
		return "", "", ErrLocked
	}
	b, err := base64.StdEncoding.DecodeString(m.s.AdminSealed)
	if err != nil {
		return "", "", err
	}
	p, err := unseal(b)
	if err != nil {
		return "", "", err
	}
	return m.s.AdminUser, string(p), nil
}

// ClearAdmin forgets the sealed admin (after the account is restored).
func (m *Manager) ClearAdmin() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.s.AdminUser, m.s.AdminSealed, m.s.DemotedUser = "", "", ""
	m.dirty = true
}

// RecordTamper notes a tamper attempt (shown on the dashboard).
func (m *Manager) RecordTamper(what string) {
	now, _ := m.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.s.TamperEvents = append(m.s.TamperEvents, now.Format(time.RFC3339)+" "+what)
	if len(m.s.TamperEvents) > 200 {
		m.s.TamperEvents = m.s.TamperEvents[len(m.s.TamperEvents)-200:]
	}
	m.dirty = true
}

// TamperEvents returns recent tamper events, newest last.
func (m *Manager) TamperEvents() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.s.TamperEvents...)
}

// RandomPassword returns a random password nobody has seen.
func RandomPassword(n int) string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_!@#%+"
	b := make([]byte, n)
	r := make([]byte, n)
	_, _ = rand.Read(r)
	for i := range b {
		b[i] = alphabet[int(r[i])%len(alphabet)]
	}
	return string(b)
}
