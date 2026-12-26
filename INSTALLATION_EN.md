# Installation (English)

NGHLS runs on a single VM. This is the short path from a fresh Debian or
Ubuntu machine to a running web interface. The German README has the full
documentation.

## Requirements

- Debian 12/13 or Ubuntu 24.04
- at least 2 vCPU / 6 GB RAM / 40 GB disk, recommended 4 vCPU / 8 GB / 60 GB
- Docker Engine with the Compose plugin

## Install

```bash
git clone https://github.com/HausJW/nghls.git
cd nghls
bash install.sh
```

`install.sh` checks Docker, creates the `.env`, generates the device token,
builds and starts everything and waits until the interface answers.

The first build takes a few minutes depending on the machine, the first
start 2-3 minutes, because OpenSearch needs time until it reports `green`.
Then open **http://\<IP\>:8080/**.

## First setup

1. **Sign in** - on the first visit only a password is set (at least 6
   characters). The user name is `admin`. There is no default password and
   none in the repository.
2. **Sources** - after setting the password you land on **Sources**. Every
   source is added there (UniFi, AdGuard, Pi-hole, FRITZ!Box, Proxmox,
   Home Assistant, Cloudflare ...); each one is checked before saving, and
   several instances per source are possible. Sources and networks can be
   changed at any time.
3. **Agents** (optional) - **Settings → Agents** gives instructions and a
   one-time code per operating system (Windows, Linux, macOS).
4. **Assistant** (optional) - **Settings → General → Assistant**: choose a
   provider and base URL, enter the API key for OpenAI or Anthropic, then
   "Load models" and pick a model. Without a model the assistant answers
   from the rules.
5. **Overview** - the page fills with data as soon as the first events
   arrive.

## Sign-in

- Stored in `data/anmeldung.json` (mode `0600`): salt and scrypt hash, no
  plain text.
- Session cookie `nghls_sitzung`, 12 hours, extended on activity.
- Five failed attempts in 15 minutes block the address for 15 minutes.
- **Forgot password:** on the machine that runs NGHLS,
  `sudo ~/nghls/werkzeuge/passwort_neu.sh` sets a new password (locally
  without a code, remotely with a one-time code). `rm data/anmeldung.json`
  and a restart lead back to the first setup.
- `NGHLS_ANMELDUNG_PFLICHT=false` disables sign-in for development only; the
  shipped default is `true`.

## Updating

**Settings → System → Version**: "Check for updates" asks for the newest
tag, "Apply update" fetches it, backs up `.env` and `config/` to
`sicherung/<date>/`, rebuilds the services and checks the reported version.
The interface is unreachable for one to two minutes; if a step fails, it
rolls back to the previous state.

## Checking that it runs

```bash
docker compose ps                                       # everything healthy/running
curl -s localhost:9200/_cluster/health                  # OpenSearch answers
curl -s -o /dev/null -w "%{http_code}\n" localhost:8080/health   # 200
```

## Security in short

- **Sign-in is required.** One account, scrypt hash, signed cookie, blocked
  after five failed attempts. No default password.
- **Credentials live in files**, not in the interface: `config/quellen.env`
  (mode `0640`), `.env` (mode `0600`). The interface only shows "set" after
  saving.
- **The scanner does nothing without permission.** Without an entry in
  `dienste/scanner/scan_targets.yaml` it scans no target; a deny list always
  wins.
- **No mail sending, no cloud requirement.** Core data and interface run
  locally. Optional enrichment may use external APIs.

For operation beyond the LAN: HTTPS through a reverse proxy, and do not
expose `9200` to the outside. See [docs/Zugang.md](docs/Zugang.md). Please
report vulnerabilities privately via [SECURITY.md](SECURITY.md).

## Limits

- **The baseline needs time.** Until then many findings stay at "low".
- **The firewall only sees routed traffic.** Container to container traffic
  runs over the bridge and needs a flow export there.
- **A device without an agent stays partly silent.** NGHLS sees what it
  does; which program does it only with an agent.
- **Beta.** The interface changes, data formats may change between
  versions.
