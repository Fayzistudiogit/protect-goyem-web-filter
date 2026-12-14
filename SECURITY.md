# Security and bypass reports

Steadfast has one job: staying on. Please report:

- **Bypasses:** any way for the person using the PC to get around the filter without an unlock (a DNS trick, a browser setting, a service or file you can change, a clock trick).
- **Lock weaknesses:** any way to unlock, pause or uninstall without the partner password or the full time lock.
- **Security bugs:** anything that lets another program or a website change settings through the dashboard (it listens on 127.0.0.1:8484 only).

Open a private security advisory on this repository (**Security**, then **Report a vulnerability**) rather than a public issue, so the bypass isn't advertised before it's fixed.

## Known limits (no need to report)

- Booting another operating system, or reinstalling or resetting Windows.
- A user who keeps full administrator rights and takes ownership of files by hand. The admin lockdown exists to close this.
- Other devices, virtual machines and WSL.
- Explicit content hosted on otherwise allowed sites. Filtering works on whole site names.
