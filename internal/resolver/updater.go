package resolver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"steadfast/internal/blocklist"
	"steadfast/internal/config"
)

// Updater keeps the downloadable blocklists fresh. Downloads only ever add
// blocks; a failed or suspiciously small download keeps the previous copy.
type Updater struct {
	Dir    string
	Server *Server
	Config func() *config.Config
	client *http.Client
}

func NewUpdater(dir string, s *Server, cfg func() *config.Config) *Updater {
	tr := &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &Updater{Dir: dir, Server: s, Config: cfg, client: &http.Client{Transport: tr, Timeout: 2 * time.Minute}}
}

func cacheName(src config.ListSource) string {
	h := sha256.Sum256([]byte(src.URL + "|" + src.Category))
	return hex.EncodeToString(h[:8]) + ".txt"
}

// LoadCached rebuilds the extra set from files already on disk.
func (u *Updater) LoadCached() int {
	b := blocklist.NewBuilder()
	n := 0
	for _, src := range u.Config().ExtraLists {
		idx, ok := blocklist.CategoryIndex(src.Category)
		if !ok {
			continue
		}
		f, err := os.Open(filepath.Join(u.Dir, cacheName(src)))
		if err != nil {
			continue
		}
		blocklist.ParseList(f, func(d string) { b.Add(d, idx); n++ })
		f.Close()
	}
	u.Server.SetExtra(b.Build())
	return n
}

func (u *Updater) fetch(ctx context.Context, src config.ListSource) error {
	if !strings.HasPrefix(src.URL, "https://") {
		return fmt.Errorf("%s: only https lists are allowed", src.URL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Steadfast-Filter/1.0")
	resp, err := u.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: HTTP %d", src.URL, resp.StatusCode)
	}
	tmp := filepath.Join(u.Dir, cacheName(src)+".part")
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, io.LimitReader(resp.Body, 200<<20))
	f.Close()
	if err != nil {
		os.Remove(tmp)
		return err
	}
	// sanity check
	f, _ = os.Open(tmp)
	n := 0
	blocklist.ParseList(f, func(string) { n++ })
	f.Close()
	if n < 100 {
		os.Remove(tmp)
		return fmt.Errorf("%s: only %d domains, keeping previous copy", src.URL, n)
	}
	return os.Rename(tmp, filepath.Join(u.Dir, cacheName(src)))
}

// Run refreshes lists shortly after start and then daily.
func (u *Updater) Run(ctx context.Context) {
	os.MkdirAll(u.Dir, 0o700)
	if n := u.LoadCached(); n > 0 {
		log.Printf("lists: loaded %d cached extra domains", n)
	}
	wait := 2 * time.Minute
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		ok := 0
		for _, src := range u.Config().ExtraLists {
			if err := u.fetch(ctx, src); err != nil {
				log.Printf("lists: %v", err)
				continue
			}
			ok++
		}
		if ok > 0 {
			n := u.LoadCached()
			log.Printf("lists: refreshed %d lists, %d extra domains", ok, n)
			wait = 24 * time.Hour
		} else {
			wait = 30 * time.Minute
		}
	}
}
