# nft-geoblock.sh

Load country IP ranges into nftables sets and filter traffic by country.

The script works in **its own table** and never touches the rules you already
have. It can only narrow traffic, never widen it: nftables evaluates every base
chain of a hook independently, and a drop wins over an accept in another chain.
Running this next to an existing firewall is therefore safe by construction.

## Requirements

`bash`, `nft`, `curl`. `python3` only for `--check`.

## Usage

```bash
curl -fsSL https://raw.githubusercontent.com/kafkiano/nft-geoblock/main/nft-geoblock.sh | sudo bash -s -- -p 80,443 DE RU
```

or

```bash
curl -O https://raw.githubusercontent.com/kafkiano/nft-geoblock/main/nft-geoblock.sh
chmod +x nft-geoblock.sh
sudo ./nft-geoblock.sh -p 80,443 DE RU
```

```
nft-geoblock.sh [-n name] [-p ports] [-P proto] [-t trusted] [-w] [-s] CC [...]
nft-geoblock.sh [-n name] --check IP
nft-geoblock.sh [-t trusted] --list CC [...]
```

| Flag | Meaning |
|------|---------|
| `-n name` | table name (default `geoip`); sets are `name`, `name6` and `acme` |
| `-p ports` | ports/ranges, comma separated, e.g. `80,443` or `1000-2000`. Without `-p` everything is filtered |
| `-P proto` | `any` (default, tcp+udp), `tcp` or `udp` |
| `-t trusted` | addresses/CIDRs that are never filtered; repeatable, comma separated |
| `-w` | whitelist mode (default: blacklist) |
| `-s` | allow port 22 to be filtered |
| `--list` | print the prefixes, apply nothing, no root needed |
| `--check IP` | report whether IP is inside the loaded sets |

## Examples

```bash
# block Germany + Russia on all ports and protocols
sudo ./nft-geoblock.sh DE RU

# block Switzerland only on 80/443 (tcp and udp)
sudo ./nft-geoblock.sh -p 80,443 CH

# allow only France on 443, everyone else is dropped there
sudo ./nft-geoblock.sh -w -p 443 FR

# 200 countries? whitelist instead of a 200 entry blacklist
sudo ./nft-geoblock.sh -w -t 83.236.165.114 DE AT CH

# just the data, for your own ruleset
./nft-geoblock.sh --list DE RU > prefixes.txt
```

## How it filters

Table `inet <name>`, three chains:

```
input    (hook input,   priority mangle, policy accept)
  iif lo accept
  ct state established,related accept
  tcp dport 22 accept            # only without -p and without -s
  tcp dport @acme accept         # certbot window, see below
  [meta l4proto {tcp,udp} th dport {...}] jump in_ports

in_ports (reached from input and forward)
  private/link-local sources accept
  trusted sources accept
  in set -> accept | drop          # whitelist | blacklist
  final verdict                    # drop | accept

forward  (hook forward, priority mangle, policy accept)
  ct state established,related accept
  [same port match] jump in_ports
```

`priority mangle` (-150) runs before `dstnat` (-100), so the port matched is the
one the client dialled, not a DNAT target. A published container port `8080` is
filtered as `8080`.

`-p` applies to **both** paths. Traffic that is forwarded is filtered on exactly
the ports you listed, nothing else.

## Blacklist and whitelist

Blacklist (default) drops the listed countries and lets everything else through.
Whitelist drops everything that is not listed.

`accept` in this table is *not* a grant of access, only an early exit from this
chain. On a host whose own firewall ends in `policy drop`, a whitelist narrows
the set of packets that reach that firewall, but does not open anything by
itself. On a host without its own firewall, whitelist behaves as expected: only
the listed countries get in.

## SSH

Port 22 is never filtered by accident:

- with `-p`, any `22` in the list (also inside a range like `20-30`) aborts.
- without `-p`, `tcp dport 22 accept` is inserted before the jump.

`-s` lifts that protection. Without `-p` and with `-s`, SSH is subject to the
country list like everything else — in whitelist mode that can lock you out.

SSH on a different port (or behind DNAT) is **not** protected. If you moved your
SSH port, put it in `-p` only if you mean it.

## Certbot

If port 80 is filtered (no `-p`, or `-p` containing 80) and certbot is present,
the script installs two renewal hooks. They do not edit the ruleset, they add a
single element to the set `acme`:

```
nft add element inet <name> acme { 80 timeout 15m }     # pre hook
nft flush set   inet <name> acme                        # post hook
```

The element expires on its own after 15 minutes, so an interrupted renewal
cannot leave port 80 open. If the table does not exist, nothing is filtered and
the pre hook exits successfully. Hooks are removed again when a later run no
longer filters port 80.

`certbot renew` runs the pre hook for every lineage, including DNS-01 ones, so
port 80 is briefly open for all of them. If that matters to you, remove the
hooks and use DNS-01.

## Docker

No special handling is needed, and the script deliberately generates no docker
rules. Forwarded container traffic falls into three cases:

- container to internet: source is a private address, never filtered.
- host to container: same, never filtered.
- internet to a published port: source is public, filtered by country — on the
  public port, as described above.

The exemption covers `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`,
`169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `198.18.0.0/15` and for IPv6
`::1/128`, `fc00::/7`, `fe80::/10`.

With **macvlan** networks containers get public addresses; the exemption no
longer applies and container-to-container traffic is filtered by country too.
Add the addresses to `-t` if that is not what you want.

## Using the data in your own ruleset

`--list` prints one prefix per line, IPv4 first, then IPv6, and needs no root:

```bash
./nft-geoblock.sh --list DE > de.txt
```

Wrap it in whatever you already have, for example:

```bash
table inet myfilter {
    set geo4 { type ipv4_addr; flags interval; }
    set geo6 { type ipv6_addr; flags interval; }

    chain input {
        type filter hook input priority filter; policy drop;
        ct state established,related accept
        iif lo accept
        ip  saddr @geo4 counter drop
        ip6 saddr @geo6 counter drop
        tcp dport 22 accept
        tcp dport { 80, 443 } accept
    }
}

# refresh
nft flush set inet myfilter geo4
nft flush set inet myfilter geo6
./nft-geoblock.sh --list DE | grep -v : | awk '{print "add element inet myfilter geo4 { " $1 " }"}' | nft -f -
./nft-geoblock.sh --list DE | grep    : | awk '{print "add element inet myfilter geo6 { " $1 " }"}' | nft -f -
```

## Checks

The ruleset is generated into a temporary file and only loaded after all checks
pass. Nothing is applied in any other case; the file is kept and its path is
printed if `nft` rejects it.

1. A network or server error during download aborts the whole run. HTTP `404`
   is not an error: for IPv4 it means "no such country", for IPv6 "this country
   has no IPv6 space", and the answer is skipped.
2. An empty IPv4 set aborts the run.
3. `nft -c` must accept the generated ruleset.

There is no cache: every run fetches current data from ipdeny.com, two requests
per country, one for each address family, so v4 and v6 always share a timestamp.

## Keeping it fresh

The table lives in the kernel, and the country data is stale after a day. A
oneshot service at boot plus a daily timer solves both, because the script
rebuilds the table from scratch — there is nothing to persist.

```ini
# /etc/systemd/system/nft-geoblock.service
[Unit]
Description=Country IP block for nftables
After=nftables.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/nft-geoblock.sh -p 80,443 DE RU
```

```ini
# /etc/systemd/system/nft-geoblock.timer
[Unit]
Description=Refresh the country IP block

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
sudo install -m 0755 nft-geoblock.sh /usr/local/sbin/nft-geoblock.sh
sudo systemctl daemon-reload
sudo systemctl enable --now nft-geoblock.timer
systemctl list-timers nft-geoblock.timer
journalctl -u nft-geoblock.service
```

If an update fails, the script aborts before touching anything and the previous
table keeps filtering: an outage at ipdeny never leaves you unprotected.

If you prefer to keep the ruleset in `/etc/nftables.conf`, save it after a run
with `nft list table inet geoip > /etc/nftables.d/geoip.nft` and `include` that
file — you still need the timer to refresh the addresses.

## Removing

```bash
sudo nft delete table inet geoip
sudo rm -f /etc/letsencrypt/renewal-hooks/{pre,post}/01-geoblock-*
```

Nothing else is written to the system.

## Limitations

- ipdeny answers the country code `zz` with a wildcard list covering most of
  IPv4 and a chunk of IPv6. Do not use `zz`; no other invalid code does this.
- Some codes exist for one family only (`eu` has IPv4 space, no IPv6), and a few
  territories are not available at all (`xk`, `uk` — use `gb`).
- `--list` writes nothing, but the apply path needs root and `nft`.
- Two concurrent runs on the same table name are prevented by a lock in
  `/run/nft-geoblock-<name>.lock`.
