# Steadfast

**A web filter for Windows that you can't switch off on impulse.**

[![Build](https://github.com/Fayzistudiogit/protect-goyem-web-filter/actions/workflows/build.yml/badge.svg)](https://github.com/Fayzistudiogit/protect-goyem-web-filter/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/Fayzistudiogit/protect-goyem-web-filter)](https://github.com/Fayzistudiogit/protect-goyem-web-filter/releases/latest)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-green)](LICENSE)

Steadfast blocks pornography and other adult content in every browser and app on a Windows PC. It's built to be hard to remove: the unlock password belongs to someone else, or to a timer. It is based on the K9 Web Protection blocklists (1.2 million sites in 30 categories) and works at the DNS level, so it covers everything without touching your HTTPS traffic.

<p align="center"><img src="docs/images/overview.png" alt="Steadfast dashboard overview" width="860"></p>

## Download

Get the latest **[steadfast.exe](https://github.com/Fayzistudiogit/protect-goyem-web-filter/releases/latest/download/steadfast.exe)** for normal Intel or AMD PCs, or **[steadfast-arm64.exe](https://github.com/Fayzistudiogit/protect-goyem-web-filter/releases/latest/download/steadfast-arm64.exe)** for ARM PCs such as Snapdragon laptops or the Surface Pro X. You can also browse [all releases](https://github.com/Fayzistudiogit/protect-goyem-web-filter/releases).

Every release is built from this source by [GitHub Actions](.github/workflows/build.yml). Before it's published, it's installed, attacked and uninstalled on a real Windows machine ([the test](scripts/e2e-windows.ps1)). SHA-256 checksums are in `SHA256SUMS.txt`.

## Features

| | |
|---|---|
| **Category filtering** | 30 categories, 4 presets (Minimal, Moderate, Default, High) plus custom. Pornography alone has 940,000+ domains, plus the adult top-level domains (.xxx, .porn, .sex, .adult). |
| **Auto-updating lists** | HaGeZi NSFW and StevenBlack porn lists are downloaded every day. Downloads can only add blocks. |
| **Second filter layer** | Lookups go to Cloudflare for Families or CleanBrowsing Adult over encrypted DNS. Those services block adult sites too, so a site missing from one list is usually caught by the other. |
| **SafeSearch forced** | Google, Bing, DuckDuckGo, Yandex and Pixabay are locked to SafeSearch. YouTube Restricted Mode can be strict or moderate. Search engines that can't be forced safe are blocked. |
| **Keyword blocking** | Blocks any site whose name contains a word like "porn" or "xxx", even if it's on no list. This also catches Google Translate proxy addresses. |
| **Allow / block lists** | Your own exceptions and extra blocks. Subdomains are included. |
| **Focus mode** | Blocks social media, chat and video for 30 minutes up to a full day. You can't end it early without an unlock. |
| **Internet hours** | Sets the hours each day when the internet works. The clock is checked against internet time, so changing the PC clock doesn't help. |
| **Anti-bypass** | Blocks VPNs, proxies, Tor, encrypted-DNS bypasses, Incognito/InPrivate, and hosts-file tricks (details below). |
| **Activity log** | Records every blocked site and every tamper attempt. |
| **Dashboard** | A local web page at http://127.0.0.1:8484 |

## The lock

Every change that makes protection **stricter** saves straight away. Every change that **loosens** it needs an unlock: turning off a category, allowing a site, a shorter time lock, wider internet hours, pausing, ending focus mode, or uninstalling.

There are two ways to unlock. You can use both.

1. **Accountability partner.** During setup, you hand the keyboard to someone you trust and they type a password you never see. They can unlock Steadfast for 30 minutes. After five wrong guesses it locks for a while, and the wait doubles with each further wrong guess.
2. **Time lock.** You ask to unlock, then wait 24 hours to 30 days (72 hours by default). You can cancel at any time. The countdown uses the computer's monotonic clock and is checked against network time from the encrypted DNS server. Changing the Windows clock does nothing. The time lock always exists, so you can never lock yourself out for good.

<p align="center">
  <img src="docs/images/unlock-needed.png" alt="Loosening needs an unlock" width="420">
  <img src="docs/images/time-lock.png" alt="Time lock countdown" width="420">
</p>

### Locking away your Windows admin rights (recommended)

An administrator can, with effort, remove any filter. This is true of every product, including K9 and Covenant Eyes. The real fix is to stop using an administrator account day to day.

Steadfast can do this for you. In setup, or under **Lock & unlock**, it creates an administrator called `SteadfastAdmin` with a random 28-character password that nobody ever sees. It then makes your own account a standard user. The password is stored encrypted with Windows DPAPI in a folder only the SYSTEM account can read. Steadfast only shows it after an unlock, and gives you your admin rights back when you uninstall.

Steadfast saves the password before it changes your account, so a way back exists at every step.

The `SteadfastAdmin` account is hidden from the sign-in screen. When Windows asks for admin rights, choose **More choices** and type `SteadfastAdmin`.

**Safety net:** this is new software. Let it run for a few days before you lock your admin rights away. Once you do, unlock once with your partner, open **Show admin password**, and have your partner write it down and keep it. If Steadfast ever broke completely, that paper would be your way back in.

## How it's protected against tampering

| Layer | What it does |
|---|---|
| Two Windows services | `SteadfastFilter` and `SteadfastGuard` run as SYSTEM from two copies of the program. Each one restarts or reinstalls the other, and the guard restarts the filter if it stops responding. |
| Service permissions | Administrators can't stop, disable, reconfigure or delete either service, because only SYSTEM can. The services don't even accept a stop request. |
| Crash recovery | Windows restarts either service within one second if its process is killed. |
| Safe Mode | Both services are registered to run in Safe Mode too. |
| Repair tasks | Scheduled tasks run a repair at startup and every 5 minutes, and recreate anything that's missing. |
| File & registry locks | The program folder, data folder and service keys can be changed only by SYSTEM. The file owner's implicit rights are removed, so taking ownership doesn't help. |
| DNS enforcement | Every network adapter is pointed at 127.0.0.1 / ::1, and this is checked every 15 seconds. Wi-Fi changes, new adapters and manual edits are all undone. |
| Firewall | DNS (port 53) can only reach the filter and the family-safe resolvers. DNS-over-TLS and DNS-over-QUIC are blocked. Public resolvers (Google, Cloudflare 1.1.1.1, Quad9, NextDNS and others) are blocked completely. So are OpenVPN, WireGuard, IPsec, PPTP and Tor ports. The firewall is switched back on if someone turns it off. |
| Browser policies | Chrome, Edge, Brave and Firefox can't use their own secure DNS. Proxies are disabled, private windows are off, SafeSearch and YouTube restriction are forced, and Brave's Tor and VPN are disabled. |
| Windows DoH | Windows' own DNS-over-HTTPS is blocked by policy. |
| VPN / Tor programs | More than 60 VPN, proxy and Tor programs (Tor, Psiphon, NordVPN, Proton, WARP, WireGuard, v2ray…) are closed within 3 seconds. |
| Hosts file | Lines that point a name at a public IP are disabled, because they would skip DNS. |
| Fail closed | If the filter is killed, the PC loses internet access instead of losing the filter. |
| Restarts | A restart re-locks immediately and ends any pause. Focus mode carries over. |

## What it can't stop (be honest with yourself)

- **Booting another OS or reinstalling Windows.** No software can prevent this. A BIOS/UEFI password set by your partner makes it much harder.
- **An administrator who really wants to.** If you skip the admin lockdown, someone with your admin rights and enough know-how can take ownership of files and remove things by hand. Steadfast makes this slow and annoying, and logs it, but cannot make it impossible.
- **Other devices.** Your phone, tablet or a friend's laptop aren't covered. For your home network, set your router's DNS to `1.1.1.3` / `1.0.0.3` (Cloudflare for Families) or use the BlockerFlow app on Android.
- **Content inside allowed sites.** Steadfast blocks whole sites by name. It doesn't see individual pages, so explicit posts on a mostly clean site can get through. The "NSFW-heavy social sites" category (Reddit, X, Tumblr, Imgur…) exists for this; turn it on if those sites are a weak spot.
- **Virtual machines and WSL** may use their own network path.
- **Browsers that ignore Windows policies.** Opera, Vivaldi and others can be pointed at an obscure encrypted DNS server by IP address. Most well-known servers are already blocked.

## Install

1. Download [`steadfast.exe`](https://github.com/Fayzistudiogit/protect-goyem-web-filter/releases/latest/download/steadfast.exe) (or `steadfast-arm64.exe` on ARM PCs).
2. Double-click it and answer **Y**. Windows asks for administrator rights.
3. The dashboard opens. **Finish setup within 60 minutes.** Until then, every setting is open.
   - Choose how strict it should be.
   - Let your partner set their password, and choose the time lock.
   - Lock away your admin rights.
4. Sign out and back in if you locked your admin rights away.

<p align="center"><img src="docs/images/setup.png" alt="Setup wizard" width="700"></p>

To open the dashboard later, go to http://127.0.0.1:8484 or run `steadfast.exe` again.

Windows SmartScreen may warn that the program is unrecognised, because it isn't code-signed. Click **More info**, then **Run anyway**. Or build it yourself from source (see below).

## Uninstall

1. Unlock (partner password or time lock).
2. Go to **Lock & unlock**, then **Uninstall**. Or, while unlocked, run `steadfast.exe uninstall` as administrator.

This puts DNS back to automatic, removes the firewall rules, policies, services, tasks and files, and gives your admin rights back.

## Commands

```
steadfast.exe              open the dashboard (offers to install)
steadfast.exe install      install and start
steadfast.exe status       print status as JSON
steadfast.exe uninstall    remove (only while unlocked)
steadfast.exe dev          run in the foreground without changing the system (testing)
```

## Build from source

You need Go 1.24 or newer. Dependencies are vendored, so the build works offline.

**On Windows (PowerShell):**

```powershell
git clone https://github.com/Fayzistudiogit/protect-goyem-web-filter.git
cd protect-goyem-web-filter
.\build.ps1 -Version 1.0.0          # creates dist\steadfast.exe, dist\steadfast-arm64.exe and SHA256SUMS.txt
```

**On Linux or macOS:**

```sh
make windows VERSION=1.0.0
```

**Other tasks:**

```sh
make test                          # go vet (both platforms) + unit tests
make dev                           # run the filter in the foreground without changing the system:
                                   #   DNS on 127.0.0.1:5353, dashboard on http://127.0.0.1:8484
make lists K9=../K9-Web-Protection # rebuild the embedded blocklists
```

**Releases:** either push a tag (`git tag v1.0.1 && git push --tags`), or open **Actions → Build → Run workflow** and enter a tag such as `v1.0.1`. CI tests, builds, runs the Windows end-to-end test, and publishes the release with the binaries only if everything passes.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the code layout and [SECURITY.md](SECURITY.md) to report a bypass.

## Files

- `C:\Program Files\Steadfast\steadfast.exe`: the filter service
- `C:\ProgramData\Steadfast\bin\steadfast-guard.exe`: the guard service
- `C:\ProgramData\Steadfast\`: settings, lock state, the blocked-sites log and service logs (readable only by SYSTEM)

## Troubleshooting

- **No internet after install.** Something else may already use port 53, such as Internet Connection Sharing or a local DNS server. Check `C:\ProgramData\Steadfast\service-filter.log`. You'll need an unlock to uninstall.
- **Hotel or airport Wi-Fi login page doesn't show.** Open `http://neverssl.com`. The filter falls back to plain family DNS, which login pages can see.
- **A legitimate site is blocked.** Use **Test a site** to see why, then add it to **Always allow**. This needs an unlock, on purpose.
- **Network printers or NAS names don't resolve.** LAN names can't be looked up through the filter. Use the device's IP address instead.

## Licence

GPL-3.0. The blocklists are from K9 Web Protection / BlockerFlow (GPL-3.0 and CC BY-SA 4.0), HaGeZi (GPL-3.0) and StevenBlack (MIT). See `licenses/`.
