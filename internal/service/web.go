package service

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"net"
	"net/http"
	"runtime"
	"sort"
	"strings"
	"time"

	"steadfast/assets"
	"steadfast/internal/blocklist"
	"steadfast/internal/config"
	"steadfast/internal/lock"
	"steadfast/internal/resolver"
)

func (a *App) serveWeb(ctx context.Context) {
	addr := a.WebAddr
	if addr == "" {
		addr = "127.0.0.1:8484"
	}
	srv := &http.Server{Addr: addr, Handler: a.routes(), ReadHeaderTimeout: 5 * time.Second}
	go func() { <-ctx.Done(); srv.Close() }()
	for ctx.Err() == nil {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			log.Printf("web: %v (retrying)", err)
			time.Sleep(5 * time.Second)
			continue
		}
		log.Printf("dashboard on http://%s", addr)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("web: %v", err)
			time.Sleep(time.Second)
			continue
		}
		return
	}
}

type apiFunc func(r *http.Request) (any, error)

// guard rejects requests that do not come from this computer's dashboard:
// the Host must be the loopback address (defeats DNS rebinding) and writes
// must carry a custom header (a web page on another site cannot add it
// without a CORS pre-flight, which we never approve).
func (a *App) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, port, _ := net.SplitHostPort(r.Host)
		if (host != "127.0.0.1" && host != "localhost") || port != portOf(a.WebAddr) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet && r.Header.Get("X-Steadfast") != "1" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func portOf(addr string) string {
	if addr == "" {
		return "8484"
	}
	_, p, _ := net.SplitHostPort(addr)
	return p
}

func (a *App) api(fn apiFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v, err := fn(r)
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			body := map[string]any{"error": err.Error()}
			var le *LoosenError
			if errors.As(err, &le) {
				body["reasons"] = le.Reasons
				body["needsUnlock"] = true
			}
			if errors.Is(err, lock.ErrLocked) {
				body["needsUnlock"] = true
			}
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(body)
			return
		}
		if v == nil {
			v = map[string]bool{"ok": true}
		}
		json.NewEncoder(w).Encode(v)
	}
}

func decode(r *http.Request, v any) error {
	if r.Body == nil {
		return errors.New("empty body")
	}
	return json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(v)
}

func (a *App) routes() http.Handler {
	mux := http.NewServeMux()
	webFS, _ := fs.Sub(assets.Web, "web")
	mux.Handle("GET /", http.FileServer(http.FS(webFS)))

	mux.HandleFunc("GET /api/health", a.api(func(*http.Request) (any, error) { return map[string]string{"status": "ok"}, nil }))
	mux.HandleFunc("GET /api/status", a.api(a.apiStatus))
	mux.HandleFunc("GET /api/config", a.api(func(*http.Request) (any, error) { return a.Config(), nil }))
	mux.HandleFunc("POST /api/config", a.api(func(r *http.Request) (any, error) {
		var c config.Config
		if err := decode(r, &c); err != nil {
			return nil, err
		}
		if err := a.UpdateConfig(&c); err != nil {
			return nil, err
		}
		return a.Config(), nil
	}))
	mux.HandleFunc("POST /api/config/check", a.api(func(r *http.Request) (any, error) {
		var c config.Config
		if err := decode(r, &c); err != nil {
			return nil, err
		}
		c.Clean()
		return map[string]any{"reasons": config.Loosens(a.Config(), &c)}, nil
	}))
	mux.HandleFunc("GET /api/categories", a.api(func(*http.Request) (any, error) {
		type cat struct {
			blocklist.Category
			Domains int `json:"domains"`
		}
		var out []cat
		for _, c := range blocklist.Categories {
			out = append(out, cat{c, a.counts[c.Key]})
		}
		return map[string]any{"categories": out, "levels": blocklist.Levels}, nil
	}))
	mux.HandleFunc("GET /api/log", a.api(func(*http.Request) (any, error) { return a.dns.Recent(500), nil }))
	mux.HandleFunc("GET /api/tamper", a.api(func(*http.Request) (any, error) { return a.lock.TamperEvents(), nil }))
	mux.HandleFunc("POST /api/tamper", a.api(func(r *http.Request) (any, error) {
		var in struct{ What string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if in.What != "" && len(in.What) < 300 {
			a.tamper("guard: " + in.What)
		}
		return nil, nil
	}))
	mux.HandleFunc("POST /api/test", a.api(func(r *http.Request) (any, error) {
		var in struct{ Domain string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		d := blocklist.Normalize(strings.TrimPrefix(strings.TrimPrefix(strings.SplitN(strings.TrimPrefix(strings.TrimPrefix(in.Domain, "https://"), "http://"), "/", 2)[0], "www."), "*."))
		if d == "" {
			return nil, errors.New("enter a domain like example.com")
		}
		dec := a.dns.Decide(d)
		res := map[string]any{"domain": d, "reason": dec.Reason, "category": dec.Category, "match": dec.Match, "target": dec.Target}
		switch dec.Action {
		case resolver.Block, resolver.NXDomain:
			res["result"] = "blocked"
		case resolver.Rewrite:
			res["result"] = "safesearch"
		default:
			res["result"] = "allowed"
		}
		return res, nil
	}))

	mux.HandleFunc("POST /api/focus", a.api(func(r *http.Request) (any, error) {
		var in struct{ Minutes int }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if in.Minutes < 1 {
			return nil, errors.New("choose a duration")
		}
		a.lock.StartFocus(time.Duration(in.Minutes) * time.Minute)
		a.policyChanged()
		return nil, nil
	}))
	mux.HandleFunc("POST /api/focus/stop", a.api(func(*http.Request) (any, error) {
		if err := a.lock.StopFocus(); err != nil {
			return nil, err
		}
		a.policyChanged()
		return nil, nil
	}))
	mux.HandleFunc("POST /api/pause", a.api(func(r *http.Request) (any, error) {
		var in struct{ Minutes int }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if err := a.lock.Pause(time.Duration(in.Minutes) * time.Minute); err != nil {
			return nil, err
		}
		a.policyChanged()
		return nil, nil
	}))
	mux.HandleFunc("POST /api/resume", a.api(func(*http.Request) (any, error) {
		a.lock.Resume()
		a.policyChanged()
		return nil, nil
	}))

	mux.HandleFunc("POST /api/unlock/partner", a.api(func(r *http.Request) (any, error) {
		var in struct{ Password string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		err := a.lock.UnlockWithPartner(in.Password)
		a.saveAll()
		if err != nil {
			a.tamper("wrong partner password entered")
		}
		return nil, err
	}))
	mux.HandleFunc("POST /api/unlock/request", a.api(func(*http.Request) (any, error) {
		a.lock.RequestUnlock(a.Config().TimeLockHours)
		a.saveAll()
		return nil, nil
	}))
	mux.HandleFunc("POST /api/unlock/cancel", a.api(func(*http.Request) (any, error) {
		a.lock.CancelRequest()
		a.saveAll()
		return nil, nil
	}))
	mux.HandleFunc("POST /api/unlock/claim", a.api(func(*http.Request) (any, error) {
		err := a.lock.ClaimUnlock(a.Config().TimeLockHours)
		a.saveAll()
		return nil, err
	}))
	mux.HandleFunc("POST /api/relock", a.api(func(*http.Request) (any, error) {
		a.lock.Relock()
		a.lock.FinishSetup()
		a.policyChanged()
		a.saveAll()
		return nil, nil
	}))
	mux.HandleFunc("POST /api/partner", a.api(func(r *http.Request) (any, error) {
		var in struct{ Name, Password string }
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		err := a.lock.SetPartner(strings.TrimSpace(in.Name), in.Password)
		a.saveAll()
		return nil, err
	}))
	mux.HandleFunc("POST /api/partner/remove", a.api(func(*http.Request) (any, error) {
		err := a.lock.RemovePartner()
		a.saveAll()
		return nil, err
	}))
	mux.HandleFunc("POST /api/setup/finish", a.api(func(*http.Request) (any, error) {
		a.lock.FinishSetup()
		a.lock.Relock()
		a.saveAll()
		return nil, nil
	}))
	mux.HandleFunc("POST /api/lockdown", a.api(func(*http.Request) (any, error) {
		name, err := a.Lockdown()
		if err != nil {
			return nil, err
		}
		return map[string]string{"user": name}, nil
	}))
	mux.HandleFunc("POST /api/admin/restore", a.api(func(*http.Request) (any, error) { return nil, a.RestoreAdmin() }))
	mux.HandleFunc("POST /api/admin/reveal", a.api(func(*http.Request) (any, error) {
		u, p, err := a.lock.RevealAdmin()
		if err != nil {
			return nil, err
		}
		return map[string]string{"user": u, "password": p}, nil
	}))
	mux.HandleFunc("POST /api/uninstall", a.api(func(*http.Request) (any, error) { return nil, a.Uninstall() }))
	return a.guard(mux)
}

func (a *App) apiStatus(*http.Request) (any, error) {
	cfg := a.Config()
	st := a.lock.Status(cfg.TimeLockHours)
	stats := a.dns.Stats()
	type kv struct {
		Key   string `json:"key"`
		Count uint64 `json:"count"`
	}
	var top []kv
	for k, v := range stats.ByCategory {
		top = append(top, kv{k, v})
	}
	sort.Slice(top, func(i, j int) bool { return top[i].Count > top[j].Count })
	now, trusted := a.lock.Now()
	return map[string]any{
		"version":     Version,
		"os":          runtime.GOOS,
		"lock":        st,
		"stats":       stats,
		"top":         top,
		"level":       cfg.Level,
		"categories":  len(cfg.Categories),
		"timeLock":    cfg.TimeLockHours,
		"schedule":    cfg.Schedule.Enabled,
		"safeSearch":  cfg.SafeSearch,
		"now":         now,
		"trustedTime": trusted,
		"tamper":      len(a.lock.TamperEvents()),
	}, nil
}
