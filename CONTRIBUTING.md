# Contributing

## Layout

| Path | What's there |
|---|---|
| `main.go`, `main_windows.go` | Command-line interface, Windows service entry points, installer |
| `internal/resolver` | The DNS server: policy decisions, SafeSearch rewrites, DoH upstreams, cache, list updater |
| `internal/blocklist` | Category definitions and the compact domain set |
| `internal/config` | Settings and the ratchet (which changes loosen protection) |
| `internal/lock` | Partner password, time lock, unlock window, sealed admin password |
| `internal/enforce` | Windows integration: adapter DNS, firewall, policies, services, ACLs, accounts |
| `internal/service` | Ties everything together, plus the dashboard API |
| `assets/web` | The dashboard (plain HTML, CSS and JS, no build step) |
| `assets/lists` | Compiled blocklists (gzip), produced by `tools/buildlists` |
| `scripts/e2e-windows.ps1` | Full install and tamper test, run by CI on a throw-away Windows VM |

## Develop

```
go test ./internal/...      # unit tests, any OS
go run . dev                # filter in the foreground: DNS on 127.0.0.1:5353, dashboard on :8484
make windows                # or .\build.ps1 on Windows
```

`steadfast dev` changes nothing on your system, so you can safely test the dashboard and DNS behaviour there. Never run `scripts/e2e-windows.ps1` on your own PC.

## Rules for changes

- **Fail closed.** If something goes wrong, the user should lose the internet, not the filter.
- **The ratchet is sacred.** Any new setting needs a rule in `config.Loosens` saying which direction is stricter, plus a test.
- **No new unlock paths.** Anything that loosens protection must check `lock.Unlocked()`.
- Dependencies are vendored. Keep it that way, so the program builds offline from a source zip.
