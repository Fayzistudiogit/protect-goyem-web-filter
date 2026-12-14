# Changelog

## 1.0.0 (2026-12-14)

First release.

- DNS-level filter for every app and browser. It uses the 30 K9 Web Protection categories (1.2 million domains), plus the HaGeZi NSFW and StevenBlack porn lists, which update every day.
- Lookups go through Cloudflare for Families or CleanBrowsing Adult over DNS-over-HTTPS, with a plain-DNS fallback for hotel and airport login pages.
- SafeSearch is forced on Google, Bing, DuckDuckGo, Yandex and Pixabay. YouTube Restricted Mode is on, and search engines without SafeSearch are blocked.
- Hostname keywords, your own block and allow lists, focus mode, internet hours, and an activity log.
- Lock model: stricter changes always save, and loosening needs an unlock. You can unlock with a partner password or a time lock (24 hours to 30 days). The time lock uses the monotonic clock checked against network time.
- Optional admin lockdown: a hidden administrator with a random password, sealed with DPAPI. Your account becomes a standard user.
- Tamper resistance:
  - two SYSTEM services that watch each other and can't be stopped or deleted by administrators
  - Safe Mode support and repair tasks
  - locked files and registry keys
  - firewall rules against outside DNS, DoT, DoQ, public resolvers, VPNs and Tor
  - browser policies, and Windows DoH turned off
  - VPN and Tor programs closed on sight, and hosts-file bypasses removed
- Local dashboard at http://127.0.0.1:8484 with a first-run setup wizard.
