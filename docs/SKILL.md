---
name: enumdns-recon
description: Invoke this skill to perform authorized DNS reconnaissance with EnumDNS — enumerate a domain, discover Active Directory domain controllers, dump AD-integrated DNS records (ADIDNS) with domain credentials, and run queries through a custom DNS server.
---

# EnumDNS Recon (DNS & Active Directory reconnaissance)

Under an **authorized** engagement, use [EnumDNS](https://github.com/helviojunior/enumdns) to map a target's DNS surface: resolve records, discover **domain controllers / global catalogs** via SRV, and — when domain credentials are available — dump **AD-integrated DNS zones (ADIDNS)** over LDAP. All queries can be pointed at a **custom DNS server**.

---

## Boundaries and prohibitions (agents must read · violation means going out of bounds)

This skill **only performs DNS/AD reconnaissance and record collection**; it is not the vulnerability-hunting, exploitation, or lateral-movement phase.

| Scope | Allowed | Prohibited |
|---|---|---|
| **Target** | Resolve records, enumerate SRV/DC/GC, dump ADIDNS zones, read SOA | Modifying/creating/deleting DNS records or zones, writing to LDAP, DoS, cache poisoning |
| **Auth** | Use credentials the engagement **already granted** (password, NTLM hash, Kerberos ccache) | Brute-forcing, guessing, phishing, or cracking credentials |
| **Volume** | Rate-limited enumeration within agreed scope | Mass-targeting domains outside the authorized scope |

- EnumDNS is **for educational use or environments where you have explicit, legal authorization**. Confirm scope before running.
- Never pass the user's personal data to third-party resolvers. Prefer the target's own / an in-scope DNS server.
- Treat dumped records as sensitive engagement data; store under the engagement workspace only.

---

## Prerequisites

- A shell on Linux, macOS, or Windows.
- For ADIDNS (task 4): valid in-scope AD credentials and network reach to a domain controller's LDAP port (389, or 636 for LDAPS).
- Global flags worth knowing (apply to every command):
  - `-s, --server <ip>` — DNS server to query (see [task 5](#5--use-a-custom-dns-server)).
  - `--port <n>` (default 53), `--protocol TCP|UDP` (default UDP).
  - `-o, --write-text-file <file>`, `--write-jsonl`, `--write-csv`, `--write-db` — output writers (combinable). See [Saving output for parsing](#saving-output-json--sqlite-for-parsing).
  - `-X, --proxy socks5://host:port` — route traffic through a SOCKS proxy.
  - `-T, --timeout <sec>` (default 60), `-t, --threads <n>` (default 6).

---

## Execution roadmap

```
1. Install  →  2. Recon a domain  →  3. Find Domain Controllers
                                   →  4. Dump ADIDNS (with credentials)
                                   →  5. Any of the above via a custom DNS server
```

Each task below is self-contained; run only the ones the engagement needs.

---

## 1 — Install EnumDNS

Install from the latest GitHub release. Full procedures: [INSTALL.md](https://github.com/helviojunior/enumdns/blob/main/INSTALL.md).

**Linux:**
```bash
apt install -y curl jq
url=$(curl -s https://api.github.com/repos/helviojunior/enumdns/releases | jq -r '[ .[] | {id: .id, assets: [ .assets[] | select(.name|match("linux-amd64.tar.gz$")) | {browser_download_url: .browser_download_url} ]} | select(.assets != []) ] | sort_by(.id) | reverse | first(.[].assets[]) | .browser_download_url')
cd /tmp && rm -rf enumdns-latest.tar.gz enumdns
wget -nv -O enumdns-latest.tar.gz "$url" && tar -xzf enumdns-latest.tar.gz
rsync -av enumdns /usr/local/sbin/ && chmod +x /usr/local/sbin/enumdns
enumdns version
```

**macOS:** install Homebrew if needed, `brew install curl jq`, then run the same download logic with `darwin-${arch}.tar.gz` (arch = `amd64` or `arm64`). See INSTALL.md.

**Windows:** run the `Invoke-Downloadenumdns` PowerShell function from INSTALL.md.

**Build from source (this repo):** `make local` (the project's standard build target), then use the binary in `./build/`.

**Verify:** `enumdns version` prints a version → installation succeeded.

---

## 2 — Recon a domain

The `recon` module resolves a domain's records (CNAME, MX, TXT, NS, SRV, A, AAAA, …), links each record to its zone **SOA**, and automatically follows discovered subdomains/zones.

```bash
# Single domain, text output
enumdns recon -d target.com -o enumdns.txt

# Multiple domains from a list, persist to the SQLite DB
enumdns recon -L domains.txt --write-db

# JSONL output for later processing
enumdns recon -d target.com --write-jsonl
```

Key flags:
- `-d, --dns-name <domain>` — single domain, **or** `-L, --dns-list <file>` — one domain per line.
- `-I, --IgnoreNonexistent` — with `-L`, skip names whose SOA can't be found instead of erroring.
- `--allow-parent-soa` — when the name isn't a zone apex (e.g. `www.target.com`), resolve the parent zone's SOA instead of failing.
- `--allow-tld` — required to enumerate a public suffix / TLD (refused by default as a safety guard).

Notes:
- recon runs a best-effort connectivity probe against `google.com`; it only **warns** on failure (expected with internal-only resolvers), then continues.
- Output is deduplicated and every record carries its zone apex in the `soa` column.

---

## 3 — Find Domain Controllers

Domain controller / Global Catalog discovery is built into `recon`: it probes the AD service SRV records `_ldap._tcp.<domain>` and `_gc._tcp.<domain>` and flags each resolved host as **DC** and/or **GC**.

> **AD environment:** for a recon in an Active Directory environment the `-s` flag **must** point
> to a DNS server that is authoritative for the AD zone — typically one of the **domain controllers**
> (DCs usually run the AD-integrated DNS). A public resolver (8.8.8.8, 1.1.1.1, …) will not return the
> internal `_msdcs` / `_ldap._tcp` / `_gc._tcp` SRV records, so DC/GC discovery will come back empty.

```bash
# Discover DCs/GCs for an AD domain (query the domain's own DNS for best results)
enumdns recon -d corp.local -s 10.0.0.1 -o dcs.txt

# Persist to DB so other modules (e.g. `ad`) can reuse the discovered servers
enumdns recon -d corp.local -s 10.0.0.1 --write-db
```

- `-s <dc-ip-or-internal-dns>` — point at the AD/internal DNS so the `_msdcs`, `_ldap._tcp`, and `_gc._tcp` SRV records resolve. A public resolver usually won't return them.
- Results tagged `SRV` with DC/GC markers are the domain controllers and global catalogs; their A/AAAA records give the IPs.
- When you `--write-db`, the `ad` module (task 4) can read these SRV targets directly instead of rediscovering them.

> **Don't know the domain name yet?** `recon` and `ad` both need the AD domain (`-d`).
> If you only have a Windows host IP, recover its domain/FQDN with nmap's SMB discovery script:
> ```bash
> nmap -Pn --script=smb-os-discovery <IP>
> ```
> The output's `Domain name` / `FQDN` / `NetBIOS domain name` fields give you the value to pass as `-d`.

---

## 4 — Dump AD DNS records (ADIDNS) with domain credentials

The `ad` module dumps **every DNS zone and record stored inside Active Directory** (the `DomainDnsZones` / `ForestDnsZones` partitions) by querying a domain controller over LDAP and decoding the binary `dnsRecord` attribute. Use this when the engagement has granted domain credentials.

It discovers DCs/GCs from the domain (via recon, task 3) unless you force a server with `--target-ip`.

**Three authentication methods:**

```bash
# a) Username + password
enumdns ad -s 10.0.0.1 -d corp.local -u jdoe -p 'Passw0rd!' -o adidns.txt

# b) NTLM hash / pass-the-hash  (format: NT  or  LM:NT)
enumdns ad -s 10.0.0.1 -d corp.local -u jdoe -H aad3b435b51404eeaad3b435b51404ee:<nthash> --write-db

# c) Kerberos ticket cache (ccache)
KRB5CCNAME=/tmp/jdoe.ccache enumdns ad -s 10.0.0.1 -d corp.local -k --write-db
```

Key flags:
- `-d, --domain <realm>` — AD domain; used to discover DCs/GCs when `--target-ip` is not set. **Required** unless `--target-ip` is given.
- `--target-ip <host>` — force a specific LDAP server, skipping Global Catalog discovery.
- `-u / -p` — username / password · `-H, --hashes NT` or `LM:NT` — pass-the-hash · `-k, --kerberos` + `--krb5-ccache <file>` (or `$KRB5CCNAME`).
- `--ldaps` — use LDAPS (TLS); `--ldap-port <n>` to override (default 389, or 636 with `--ldaps`).
- `--base-dn 'DC=corp,DC=local'` — restrict the dump to one LDAP container, skipping autodetection.

Notes:
- With no credentials, `ad` warns and attempts an anonymous bind — **usually rejected by AD**. Supply real, authorized credentials.
- On success it reports the number of records dumped across the discovered zones.

---

## 5 — Use a custom DNS server

Every command honours the global `-s, --server` flag (with `--port` / `--protocol`). Point EnumDNS at any resolver — the target's internal DNS, a specific authoritative server, or your own.

```bash
# recon against a chosen resolver on a non-standard port over TCP
enumdns recon -d target.com -s 8.8.8.8 -o enumdns.txt
enumdns recon -d corp.local -s 10.0.0.1 --port 53 --protocol TCP --write-db

# the ad module's -s is the LDAP/DC target; combine with a proxy if needed
enumdns ad -s 10.0.0.1 -d corp.local -u jdoe -p 'Passw0rd!' -X socks5://127.0.0.1:1080 --write-db
```

- For **AD work**, set `-s` to an internal DNS / domain controller so SRV records (`_ldap._tcp`, `_gc._tcp`, `_msdcs`) resolve.
- A **private/internal** server is detected and labelled accordingly; the public-name connectivity probe may warn — that is expected and non-fatal.
- Pair with `-X, --proxy socks4|socks5://[user:pass@]host:port` to reach internal resolvers through a pivot; raise `-T, --timeout` when the proxy adds latency.

---

## Saving output (JSON / SQLite) for parsing

The writer flags are **persistent** — they work on every command (`recon`, `brute`, `resolve`, `ad`, `threat-analysis`) and can be **combined** in a single run. For machine parsing, prefer **JSON Lines** (stream-friendly) or **SQLite** (queryable).

```bash
# JSON Lines — one JSON object per record (easy to stream / jq)
enumdns recon -d target.com --write-jsonl                         # → ./enumdns.jsonl (default)
enumdns recon -d target.com --write-jsonl --write-jsonl-file out.jsonl

# SQLite — queryable relational output (results + soa tables)
enumdns recon -d target.com --write-db                            # → sqlite://enumdns.sqlite3 (default)
enumdns ad -s 10.0.0.1 -d corp.local -u jdoe -p 'Passw0rd!' --write-db --write-db-uri sqlite://adidns.sqlite3

# Both at once, plus a human-readable text file
enumdns recon -d target.com --write-db --write-jsonl -o enumdns.txt
```

Writer flags (all persistent):

| Flag | Default file / URI | Notes |
|---|---|---|
| `--write-jsonl` | `enumdns.jsonl` | One JSON object per line; override path with `--write-jsonl-file <file>` |
| `--write-db` | `sqlite://enumdns.sqlite3` | SQLite by default; `--write-db-uri` also supports Postgres / MySQL |
| `--write-csv` | `enumdns.csv` | Limited column set; override with `--write-csv-file <file>` |
| `-o, --write-text-file` | — | Plain text lines |

**Parsing examples:**
```bash
# JSONL with jq — pull every A record and its IP
jq -r 'select(.result_type=="A") | "\(.fqdn)\t\(.target)"' enumdns.jsonl

# SQLite with sqlite3 — list discovered domain controllers / global catalogs
sqlite3 enumdns.sqlite3 "SELECT fqdn, target, result_type FROM results WHERE result_type='SRV';"
```

**Remote DB (Postgres/MySQL)** for shared/large engagements:
```bash
enumdns recon -L domains.txt --write-db --write-db-uri 'postgres://user:pass@db-host:5432/enumdns'
```

**Convert between formats** after the fact (direction inferred from file extensions — `.sqlite3`, `.jsonl`, `.txt`):
```bash
enumdns report convert --from-file enumdns.sqlite3 --to-file data.jsonl   # SQLite → JSONL
enumdns report convert --from-file enumdns.jsonl   --to-file db.sqlite3   # JSONL → SQLite
```

> Note: `~/.enumdns.db` is a separate internal **control** DB (tracks already-checked hosts); it is not your results output. Disable it with `--disable-control-db`, or use `-F/--force` to re-check everything.

## Definition of done

- [ ] **Install**: `enumdns version` prints a version.
- [ ] **Recon**: records resolved for the in-scope domain(s); output written to the chosen writer(s).
- [ ] **DCs**: `recon` returned SRV targets flagged DC/GC with their IPs (query via the internal DNS).
- [ ] **ADIDNS** (if credentialed): `ad` reports records dumped across zones; output persisted under the engagement workspace.
- [ ] **Custom DNS**: queries ran against the intended `-s` server (confirmed in logs).

## Additional resources

- Project overview & features: [README.md](https://github.com/helviojunior/enumdns/blob/main/README.md)
- Install procedures (Linux/macOS/Windows): [INSTALL.md](https://github.com/helviojunior/enumdns/blob/main/INSTALL.md)
- Detailed documentation (incl. threat analysis): [documentation.md](https://github.com/helviojunior/enumdns/blob/main/documentation.md)
- Per-command help: `enumdns <command> --help`
