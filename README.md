# nft-geoblock.sh

Load country IP ranges into nftables sets and filter traffic by country.

The script works in **its own table** and never touches the rules you already
have. It can only narrow traffic, never widen it: nftables evaluates every base
chain of a hook independently, and a drop wins over an accept in another chain.
Running this next to an existing firewall is therefore safe by construction.

It is meant as a **second layer** on top of a firewall that already ends in
`policy drop`. The table lives only in the kernel: after a reboot, or after
anything that runs `nft flush ruleset`, it is gone until the next run. With a
firewall underneath, that costs you the extra layer and nothing else. If this
table is the only thing between a service and the internet, read
[Keeping it fresh](#keeping-it-fresh) first.

## Requirements

`bash`, `nft`, `curl`, `md5sum`. `python3` only for `--check`.

`nft` must support comments on sets. If yours is too old, check 5 fails and
nothing is applied.

## Usage

```bash
curl -fsSLO https://raw.githubusercontent.com/kafkiano/nft-geoblock/<commit>/nft-geoblock.sh
less nft-geoblock.sh
chmod +x nft-geoblock.sh
sudo ./nft-geoblock.sh -p 80,443 DE RU
```

Put a commit hash in place of `<commit>`, so that what you read is what you
run, also next month. The short form

```bash
curl -fsSL https://raw.githubusercontent.com/kafkiano/nft-geoblock/main/nft-geoblock.sh | sudo bash -s -- -p 80,443 DE RU
```

works too, but it runs whatever `main` is at that moment as root.

```
nft-geoblock.sh [-n name] [-p ports] [-P proto] [-t trusted] [-i ifaces] [-w] [-s] [-a] [-f] CC [...]
nft-geoblock.sh [-n name] --check IP
nft-geoblock.sh [-a] --list CC [...]
```

| Flag | Meaning |
|------|---------|
| `-n name` | table name (default `geoip`); sets are `name`, `name6`, `acme` and `stamp`. `acme` and `stamp` cannot be used as table names |
| `-p ports` | ports/ranges, comma separated, e.g. `80,443` or `1000-2000`. Without `-p` everything is filtered |
| `-P proto` | `any` (default, tcp+udp), `tcp` or `udp` |
| `-t trusted` | addresses/CIDRs that are never filtered; repeatable, comma separated |
| `-i ifaces` | filter everything arriving on these interfaces (comma separated, trailing `*` allowed) instead of only what is addressed to this host. See [Guests with public addresses](#guests-with-public-addresses) |
| `-w` | whitelist mode (default: blacklist) |
| `-s` | allow port 22 to be filtered |
| `-a` | use ipdeny's aggregated IPv4 lists: the same address space in fewer, larger prefixes |
| `-f` | accept a list that shrank by more than half (skip check 4) |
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

# a router: also filter what is routed on to guests with public addresses
sudo ./nft-geoblock.sh -i eth0 -p 80,443 RU

# just the data, for your own ruleset
./nft-geoblock.sh --list DE RU > prefixes.txt
```

## How it filters

Table `inet <name>`, two chains:

```
prerouting (hook prerouting, priority mangle, policy accept)
  iif lo accept
  ct state established,related accept
  tcp dport 22 accept            # only without -p and without -s
  tcp dport @acme accept         # certbot window, see below
  fib daddr type local [meta l4proto {tcp,udp} th dport {...}] jump in_ports

in_ports
  private/link-local sources accept
  trusted sources accept
  in set -> accept | drop          # whitelist | blacklist
  final verdict                    # drop | accept
```

**Which packets.** `fib daddr type local` means: the client dialled an address
that this host owns. That covers the host's own services and every port
published from it (Docker `-p`, any DNAT of a host address). It does not cover
packets that are only passing through: connections that guests or containers
open to the outside, traffic routed to a guest with its own public address, and
frames switched on a bridge. Those are not looked at. `-i` replaces this test
by `iifname { ... }`.

**Which port.** The chain sits in `prerouting` at priority `mangle` (-150):
after conntrack (-200), so `ct state` works, and before `dstnat` (-100), so the
port matched is the one the client dialled. A container port `80` published as
`8080` is filtered with `-p 8080`, and `-p 80` leaves it alone.

Priorities only order chains of the same hook. Versions of this script that
hooked into `input` and `forward` ran after all of `prerouting`, saw the port
after DNAT and got this the wrong way round. A run of the current version
removes those two chains from an existing table.

## Blacklist and whitelist

Blacklist (default) drops the listed countries and lets everything else through.
Whitelist drops everything that is not listed.

Without `-p`, "everything" includes ICMP and ICMPv6 addressed to the host: a
ping from a filtered source gets no answer. ICMP errors that belong to an
existing connection pass as `related`.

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

The port is the one the client dials. SSH on a different port, or published
from a guest on a different port, is **not** protected. If you moved your SSH
port, put it in `-p` only if you mean it.

## Certbot

If port 80 is filtered (no `-p`, or `-p` containing 80) and certbot is present,
the script installs two renewal hooks. They do not edit the ruleset, they add a
single element to the set `acme`:

```
nft add element inet <name> acme { 80 timeout 15m }     # pre hook
nft flush set   inet <name> acme                        # post hook
```

The element expires on its own after 15 minutes, so an interrupted renewal
cannot leave port 80 open. The set itself has a default timeout of 15 minutes
too, so an element added by hand without one does not stay either. A refresh
run of the script leaves the set alone and does not close a window that a
renewal has just opened. If the table does not exist, nothing is filtered and
the pre hook exits successfully. Hooks are removed again when a later run no
longer filters port 80.

`certbot renew` runs the hooks once per invocation, not once per lineage, and it
runs them even when only DNS-01 certificates are due: port 80 stays open for
the duration of that run. If that matters to you, remove the hooks and use
DNS-01.

The hooks belong to certbot on the host. An ACME client inside a container
(Traefik, Caddy, acme.sh) never runs them: leave its HTTP-01 port out of `-p`,
or let it use a challenge that does not need port 80.

## Docker

No special handling is needed, and the script generates no docker rules.

- internet to a published port: the client dialled an address of the host, so
  the packet is filtered by country, on the published port.
- container to internet, container to container: not addressed to the host, not
  looked at.
- container to a published port on the host's address: looked at, but the
  source is private and always accepted.

Private and link-local sources are never filtered: `10.0.0.0/8`,
`100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`,
`192.168.0.0/16`, `198.18.0.0/15` and for IPv6 `::1/128`, `fc00::/7`,
`fe80::/10`.

## Guests with public addresses

VMs or containers with their own public addresses (a routed subnet, macvlan, a
Proxmox bridge) are not filtered by default, in either direction: their traffic
is not addressed to the host. They keep their own firewall.

To filter what comes in for them as well, name the interface that faces the
internet:

```bash
sudo ./nft-geoblock.sh -i eth0 -p 80,443 RU
```

Everything that arrives on `eth0` is then filtered: the host's services,
published ports and traffic routed on to guests. Connections the guests open
themselves arrive on another interface and stay untouched.

This needs an interface that only the internet side uses. If the guests are
attached to the same bridge as the uplink, the host sees one interface for both
directions; stay with the default there.

## Using the data in your own ruleset

`--list` prints one prefix per line, IPv4 first, then IPv6, and needs no root.
The checksum check applies, `-a` works:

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
2. Every list must match the `MD5SUM` file that ipdeny publishes next to it.
   On a mismatch the checksum file is fetched once more, in case ipdeny
   published new data between the two requests; after that the run aborts. This
   catches a truncated or half-written list. It does not catch a list that is
   wrong at the source. If ipdeny has no `MD5SUM` file, that is reported and
   the data is used unverified.
3. An empty IPv4 set aborts the run.
4. A list less than half as long as the loaded one, for the same countries,
   aborts the run. The loaded table remembers its countries and prefix counts
   in the comment of the set `stamp`. Another selection of countries, or `-a`,
   is another list and is not compared, so going from `DE RU` to `LI` just
   works. `-f` accepts the shorter list once; later runs compare against it.
5. `nft -c` must accept the generated ruleset.

There is no cache: every run fetches current data from ipdeny.com, two requests
per country, one for each address family, plus the two checksum files, so v4
and v6 always share a timestamp.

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
# OnFailure=<a unit of yours that sends a mail or a push message>

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/nft-geoblock.sh -p 80,443 DE RU

[Install]
WantedBy=multi-user.target
```

Do not add `RemainAfterExit=yes`: the service would stay active after its first
run, and a timer does not start a unit that is already active. The data would
be refreshed once per boot and never again.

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
sudo systemctl enable nft-geoblock.service        # the run at boot
sudo systemctl enable --now nft-geoblock.timer    # the daily run
systemctl list-timers nft-geoblock.timer
journalctl -u nft-geoblock.service
```

If an update fails, the script aborts before touching anything and the previous
table keeps filtering: an outage at ipdeny does not take a loaded table away.
A failed run is only visible in the journal and in `systemctl --failed`; use
`OnFailure=` if you want to be told. The same goes for an overlap between two
prefixes in the ipdeny data, which `nft -c` rejects on every run until it is
gone upstream.

Two things do take the table away, and the timer brings it back within a day
at the latest:

- a reboot while ipdeny cannot be reached: the run at boot fails and there is
  no table until the next successful run.
- `nft flush ruleset`. Many distributions ship an `/etc/nftables.conf` that
  starts with this line, so every restart or reload of `nftables.service`
  removes the table.

If the table must survive both, keep a copy in the ruleset that is loaded at
boot: save it after a run with
`nft list table inet geoip > /etc/nftables.d/geoip.nft` and `include` that file
from `/etc/nftables.conf`. You still need the timer to refresh the addresses.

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
- An address that is routed to the host but not configured on it (1:1 NAT for
  a guest) is not "local". Traffic to it is only filtered with `-i`.
- `-a` changes IPv4 only. IPv6 always uses the regular lists.
- `--list` writes nothing, but the apply path needs root and `nft`.
- Two concurrent runs on the same table name are prevented by a lock in
  `/run/nft-geoblock-<name>.lock`.