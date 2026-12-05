#!/usr/bin/env bash
#
# nft-geoblock.sh -- load country IP ranges into nftables sets and filter by them.
#
# usage: nft-geoblock.sh [-n name] [-p ports] [-P proto] [-t trusted] [-i ifaces]
#                        [-w] [-s] [-a] [-f] CC [...]
#        nft-geoblock.sh [-n name] --check IP
#        nft-geoblock.sh [-a] --list CC [...]
#
#   -n name    table name (default: geoip). Set names: <name>, <name>6, acme,
#              stamp
#   -p ports   ports/ranges, comma separated, e.g. 80,443 or 1000-2000.
#              Without -p all traffic is filtered.
#   -P proto   any (default: tcp+udp), tcp or udp
#   -t trusted addresses/CIDRs that are never filtered. Repeatable,
#              entries comma separated.
#   -i ifaces  filter everything that arrives on these interfaces (comma
#              separated, trailing * allowed) instead of only what is
#              addressed to this host. For routed guests with public addresses.
#   -w         whitelist mode (default: blacklist)
#   -s         allow port 22 (SSH) to be filtered
#   -a         use ipdeny's aggregated IPv4 lists (fewer, larger prefixes)
#   -f         accept a list that shrank by more than half (skip check P4)
#   --list     print the prefixes (IPv4 first, then IPv6), apply nothing,
#              no root needed
#   --check IP report whether IP is inside the loaded sets (needs python3)
#
# Data sources
#   IPv4  https://www.ipdeny.com/ipblocks/data/countries/<cc>.zone
#         https://www.ipdeny.com/ipblocks/data/aggregated/<cc>-aggregated.zone (-a)
#   IPv6  https://www.ipdeny.com/ipv6/ipaddresses/blocks/<cc>.zone
#   plus the MD5SUM file next to each. Both families in the same run so v4 and
#   v6 share one timestamp. No cache.
#
# Checks -- the ruleset is loaded only after all of them pass:
#   P1  network or server error while downloading   -> nothing applied
#   P2  a list does not match ipdeny's MD5SUM       -> nothing applied
#   P3  the IPv4 set would be empty                 -> nothing applied
#   P4  same countries as the loaded table, but the list is less than half
#       as long                                     -> nothing applied (-f)
#   P5  nft -c rejects the ruleset                  -> nothing applied
#   HTTP 404 is not an error: for IPv4 it means "no such country", for IPv6
#   "this country has no IPv6 space", and the answer is skipped. A missing
#   MD5SUM file is reported and the data is used unverified.
#
# The script can only narrow an existing ruleset, never widen it: nftables
# evaluates every base chain of a hook independently, and a drop wins over an
# accept in another chain. The accept rules in this table are therefore not a
# grant of access, only an early exit from this chain. On a host with
# "policy drop" its own firewall still decides what gets through.
#
# One base chain, hook prerouting, priority mangle (-150): after conntrack
# (-200), so "ct state" works, and before dstnat (-100), so the port matched
# is the one the client dialled, not a DNAT target. Priorities only order
# chains of the same hook; input and forward run after prerouting and would
# see the translated port. The chain looks only at packets addressed to this
# host ("fib daddr type local": its own services and published ports) or,
# with -i, at packets arriving on the named interfaces.
#
# Certbot: if -p covers port 80 (or -p is absent), renewal hooks are written.
# They add an element to the set "acme" which expires on its own after 15
# minutes. If the table does not exist, port 80 is not filtered and the hook
# reports success. Hooks are removed when port 80 is no longer affected.

set -euo pipefail

PROG=${0##*/}
NAME=geoip
PORTS=""
PROTO=any
WHITELIST=0
SSH_PROTECTED=1
LIST=0
CHECK_IP=""
IFACES=""
AGG=0
FORCE=0
TRUSTED=()
CCS=()

BASE4=https://www.ipdeny.com/ipblocks/data/countries
BASE4A=https://www.ipdeny.com/ipblocks/data/aggregated
BASE6=https://www.ipdeny.com/ipv6/ipaddresses/blocks

# Publicly routed addresses are the target; these ranges are local and are
# never filtered (docker bridges, LAN, link-local, benchmarking ranges).
BOGONS4="10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15"
BOGONS6="::1/128, fc00::/7, fe80::/10"

HOOKDIR=/etc/letsencrypt/renewal-hooks

WORK=$(mktemp -d)
KEEP=0

cleanup() {
    if (( KEEP )); then
        printf '%s: generated ruleset kept in %s\n' "$PROG" "$WORK/ruleset.nft" >&2
    else
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT

die() { printf '%s: %s\n' "$PROG" "$*" >&2; exit 1; }

usage() {
    cat >&2 <<EOF
usage: $PROG [-n name] [-p ports] [-P proto] [-t trusted] [-i ifaces]
       ${PROG//?/ } [-w] [-s] [-a] [-f] CC [...]
       $PROG [-n name] --check IP
       $PROG [-a] --list CC [...]
EOF
    exit 2
}

join4() {
    local out="" x
    for x in "$@"; do out+="${out:+, }$x"; done
    printf '%s' "$out"
}

while [[ $# -gt 0 ]]; do
    case $1 in
        -n)        [[ $# -ge 2 ]] || usage; NAME=$2;       shift 2 ;;
        -p)        [[ $# -ge 2 ]] || usage; PORTS=$2;      shift 2 ;;
        -P)        [[ $# -ge 2 ]] || usage; PROTO=$2;      shift 2 ;;
        -t)        [[ $# -ge 2 ]] || usage; TRUSTED+=("$2"); shift 2 ;;
        -i)        [[ $# -ge 2 ]] || usage; IFACES=$2;     shift 2 ;;
        -w)        WHITELIST=1;                            shift   ;;
        -s)        SSH_PROTECTED=0;                        shift   ;;
        -a)        AGG=1;                                  shift   ;;
        -f)        FORCE=1;                                shift   ;;
        --list)    LIST=1;                                 shift   ;;
        --check)   [[ $# -ge 2 ]] || usage; CHECK_IP=$2;    shift 2 ;;
        -h|--help) usage ;;
        --)        shift; while [[ $# -gt 0 ]]; do CCS+=("$1"); shift; done ;;
        -*)        die "unknown option: $1" ;;
        *)         CCS+=("$1"); shift ;;
    esac
done

[[ $NAME =~ ^[A-Za-z0-9_]+$ ]] || die "invalid table name '$NAME'"
case $NAME in
    acme|stamp) die "table name '$NAME' is reserved (it is the name of a set)" ;;
esac
case $PROTO in
    any|tcp|udp) ;;
    *) die "invalid protocol '$PROTO' (any, tcp, udp)" ;;
esac

SET4=$NAME
SET6=${NAME}6

SUFFIX4=""
if (( AGG )); then
    BASE4=$BASE4A
    SUFFIX4=-aggregated
fi

# ----------------------------------------------------------------- scope ----
# Which packets are looked at. Default: those addressed to this host, before
# DNAT -- its own services and every published port. With -i: everything that
# arrives on the named interfaces, including traffic routed on to guests.
SCOPE="fib daddr type local "
SCOPE_SHOW=local
IFL=(); IFQ=()
if [[ -n $IFACES ]]; then
    IFS=',' read -r -a parts <<< "$IFACES"
    for e in "${parts[@]}"; do
        e=${e// /}
        [[ -n $e ]] || continue
        [[ $e =~ ^[A-Za-z0-9_.-]{1,15}\*?$ ]] || die "invalid interface '$e'"
        IFL+=("$e"); IFQ+=("\"$e\"")
    done
    (( ${#IFL[@]} )) || die "-i needs at least one interface"
    SCOPE="iifname { $(join4 "${IFQ[@]}") } "
    SCOPE_SHOW=$(IFS=,; printf '%s' "${IFL[*]}")
fi

# ------------------------------------------------------------- countries ----
if (( ${#CCS[@]} > 0 )); then
    for cc in "${!CCS[@]}"; do
        CCS[$cc]=${CCS[$cc]^^}
        [[ ${CCS[$cc]} =~ ^[A-Z]{2}$ ]] || die "invalid country code '${CCS[$cc]}'"
    done
    CCS=($(printf '%s\n' "${CCS[@]}" | sort -u))
fi
require_ccs() { (( ${#CCS[@]} )) || usage; }

# --------------------------------------------------------------- trusted ----
T4=(); T6=()
for spec in "${TRUSTED[@]+"${TRUSTED[@]}"}"; do
    IFS=',' read -r -a parts <<< "$spec"
    for e in "${parts[@]}"; do
        e=${e// /}
        [[ -n $e ]] || continue
        [[ $e =~ ^[0-9A-Fa-f:./]+$ ]] || die "invalid trusted address '$e'"
        if [[ $e == *:* ]]; then T6+=("$e"); else T4+=("$e"); fi
    done
done

# ----------------------------------------------------------------- ports ----
validate_ports() {
    local ports=$1 p lo hi
    local IFS=','
    for p in $ports; do
        p=${p// /}
        if [[ $p =~ ^([0-9]+)-([0-9]+)$ ]]; then
            lo=${BASH_REMATCH[1]}; hi=${BASH_REMATCH[2]}
            (( lo >= 1 && hi <= 65535 && lo <= hi )) || die "invalid port range: $p"
            if (( SSH_PROTECTED )) && (( lo <= 22 && 22 <= hi )); then
                die "port 22 (SSH) in range '$p' must not be filtered (use -s)"
            fi
        elif [[ $p =~ ^[0-9]+$ ]]; then
            (( p >= 1 && p <= 65535 )) || die "invalid port: $p"
            if (( SSH_PROTECTED )) && (( p == 22 )); then
                die "port 22 (SSH) must not be filtered (use -s)"
            fi
        else
            die "invalid port spec: $p"
        fi
    done
}

port_spec_has_80() {
    local ports=$1 p lo hi
    local IFS=','
    for p in $ports; do
        p=${p// /}
        if [[ $p =~ ^([0-9]+)-([0-9]+)$ ]]; then
            lo=${BASH_REMATCH[1]}; hi=${BASH_REMATCH[2]}
            (( lo <= 80 && 80 <= hi )) && return 0
        elif [[ $p =~ ^[0-9]+$ ]]; then
            (( p == 80 )) && return 0
        fi
    done
    return 1
}

port_80_affected() {
    [[ -z $PORTS ]] && return 0
    port_spec_has_80 "$PORTS"
}

PORT_MATCH=""
SSH_EXC=""
if [[ -n $PORTS ]]; then
    validate_ports "$PORTS"
    case $PROTO in
        any) PORT_MATCH="meta l4proto { tcp, udp } th dport { $PORTS } " ;;
        tcp) PORT_MATCH="tcp dport { $PORTS } " ;;
        udp) PORT_MATCH="udp dport { $PORTS } " ;;
    esac
elif (( SSH_PROTECTED )); then
    SSH_EXC="tcp dport 22"
fi

# ------------------------------------------------------------- downloads ----
# http_get URL FILE
#   0 = 200, 1 = 404, 2 = anything else
http_get() {
    local url=$1 out=$2 code
    code=$(curl -sS -o "$out" -w '%{http_code}' \
                --max-time 120 --retry 2 --retry-delay 2 "$url" 2>/dev/null) || code=000
    case $code in
        200) return 0 ;;
        404) return 1 ;;
        *)   printf '%s: HTTP %s: %s\n' "$PROG" "$code" "$url" >&2
             return 2 ;;
    esac
}

# fetch_sums FAMILY
#   Leaves ipdeny's checksum list in $WORK/sums<FAMILY>, or no file if ipdeny
#   has none for that family.
fetch_sums() {
    local f=$1 base=$BASE4 rc=0
    [[ $f == 6 ]] && base=$BASE6
    http_get "$base/MD5SUM" "$WORK/sums$f" || rc=$?
    case $rc in
        2) die "download of the IPv$f checksum file failed -- nothing applied" ;;
        1) rm -f "$WORK/sums$f"
           printf '%s: ipdeny has no checksum file for IPv%s, data is not verified\n' "$PROG" "$f" >&2 ;;
    esac
}

# sum_ok FAMILY FILE NAME
sum_ok() {
    local f=$1 file=$2 name=$3 want have
    [[ -f $WORK/sums$f ]] || return 0
    want=$(awk -v n="$name" '{ x = $NF; sub(/^\*/, "", x); sub(/.*\//, "", x)
                               if (x == n) { print tolower($1); exit } }' "$WORK/sums$f")
    have=$(md5sum < "$file")
    [[ -n $want && $want == "${have%% *}" ]]
}

# verify FAMILY FILE NAME -- check P2. One retry with a fresh checksum file
# covers the case that ipdeny published new data between the two requests.
verify() {
    sum_ok "$@" && return 0
    fetch_sums "$1"
    sum_ok "$@" || die "checksum mismatch for $3 (IPv$1) -- nothing applied"
}

fetch_countries() {
    local cc rc lines4 lines6 n4 n6
    : > "$WORK/e4"
    : > "$WORK/e6"
    fetch_sums 4
    fetch_sums 6
    for cc in "${CCS[@]}"; do
        n4=${cc,,}$SUFFIX4.zone
        n6=${cc,,}.zone

        rc=0
        http_get "$BASE4/$n4" "$WORK/z4" || rc=$?
        case $rc in
            2) die "download failed for $cc -- nothing applied" ;;
            1) printf '%s: country %s has no IPv4 data at ipdeny, skipping\n' "$PROG" "$cc" >&2
               continue ;;
        esac
        verify 4 "$WORK/z4" "$n4"
        lines4=$(awk '/^[0-9]/ { print $1 }' "$WORK/z4" | tee -a "$WORK/e4" | wc -l)
        (( lines4 > 0 )) || die "no IPv4 prefixes returned for $cc -- nothing applied"

        rc=0
        http_get "$BASE6/$n6" "$WORK/z6" || rc=$?
        case $rc in
            2) die "download failed for $cc (IPv6) -- nothing applied" ;;
            1) continue ;;
        esac
        verify 6 "$WORK/z6" "$n6"
        lines6=$(awk '/:/ { print $1 }' "$WORK/z6" | tee -a "$WORK/e6" | wc -l)
        if (( lines6 == 0 )); then
            printf '%s: no IPv6 prefixes for %s\n' "$PROG" "$cc" >&2
        fi
    done
    (( $(wc -l < "$WORK/e4") > 0 )) || die "no country left after download -- nothing to do"
}

# ----------------------------------------------------------------- --list ---
if (( LIST )); then
    require_ccs
    command -v curl   >/dev/null || die "curl not installed"
    command -v md5sum >/dev/null || die "md5sum not installed"
    fetch_countries
    cat "$WORK/e4" "$WORK/e6"
    exit 0
fi

# ------------------------------------------------------------------ setup ---
[[ $EUID -eq 0 ]]            || die "must be run as root"
command -v nft    >/dev/null || die "nft not installed"
command -v curl   >/dev/null || die "curl not installed"
command -v md5sum >/dev/null || die "md5sum not installed"

exec 9>"/run/nft-geoblock-$NAME.lock"
flock -n 9 || die "another instance is already working on table '$NAME'"

# ---------------------------------------------------------------- --check ---
if [[ -n $CHECK_IP ]]; then
    command -v python3 >/dev/null || die "--check requires python3"
    found=0
    for s in "$SET4" "$SET6"; do
        nft list set inet "$NAME" "$s" >/dev/null 2>&1 || continue
        found=1
        printf '%-8s ' "$s:"
        nft list set inet "$NAME" "$s" | python3 -c '
import re, sys, ipaddress
ip  = ipaddress.ip_address(sys.argv[1])
pat = re.compile(r"[0-9a-fA-F:.]+/[0-9]+")
hits = []
for m in pat.finditer(sys.stdin.read()):
    try:
        net = ipaddress.ip_network(m.group(0), strict=False)
    except ValueError:
        continue
    if net.version == ip.version and ip in net:
        hits.append(str(net))
print(("IN SET via " + ", ".join(hits)) if hits else "NOT IN SET")
' "$CHECK_IP"
    done
    (( found )) || die "no set found: inet $NAME $SET4 / $SET6"
    exit 0
fi

# ---------------------------------------------------------------- ruleset ---
require_ccs
fetch_countries

e4=$(wc -l < "$WORK/e4")
e6=$(wc -l < "$WORK/e6")
(( e4 > 0 )) || die "IPv4 set would be empty -- nothing applied"
if (( WHITELIST && e6 == 0 )); then
    printf '%s: warning: no IPv6 space for the selected countries, whitelist mode drops all IPv6\n' "$PROG" >&2
fi
for e in "${IFL[@]+"${IFL[@]}"}"; do
    [[ $e == *\* || -e /sys/class/net/$e ]] ||
        printf '%s: warning: interface %s does not exist (yet), nothing arrives on it\n' "$PROG" "$e" >&2
done

has() { nft list "$@" >/dev/null 2>&1; }

# --------------------------------------------------------------------- P4 ---
# The set "stamp" holds no elements, only a comment: which countries the
# loaded table was built from and how many prefixes that gave. A list that is
# suddenly less than half as long for the same countries is refused; a
# different selection (or -a) is a different list and is not compared.
SEL=$(printf '%s|%s' "${CCS[*]}" "$AGG" | md5sum)
SEL=${SEL:0:16}
STAMP="sel=$SEL n4=$e4 n6=$e6"
old=$(nft list set inet "$NAME" stamp 2>/dev/null | sed -n 's/.*comment "\([^"]*\)".*/\1/p') || old=""
if [[ $old =~ ^sel=([0-9a-f]+)\ n4=([0-9]+)\ n6=([0-9]+)$ && ${BASH_REMATCH[1]} == "$SEL" ]]; then
    o4=${BASH_REMATCH[2]}; o6=${BASH_REMATCH[3]}
    if (( e4 * 2 < o4 || e6 * 2 < o6 )); then
        msg="same countries, but the list shrank (IPv4 $o4 -> $e4, IPv6 $o6 -> $e6)"
        (( FORCE )) || die "$msg -- nothing applied (-f to accept)"
        printf '%s: %s, accepted (-f)\n' "$PROG" "$msg" >&2
    fi
fi

emit_ruleset() {
    local c s def
    printf 'add table inet %s\n' "$NAME"

    # Earlier versions hooked into input and forward. Remove those chains.
    for c in input forward; do
        if has chain inet "$NAME" "$c"; then
            printf 'flush chain inet %s %s\n'  "$NAME" "$c"
            printf 'delete chain inet %s %s\n' "$NAME" "$c"
        fi
    done

    printf 'add chain inet %s prerouting { type filter hook prerouting priority mangle; policy accept; }\n' "$NAME"
    printf 'add chain inet %s in_ports\n' "$NAME"
    for c in prerouting in_ports; do
        printf 'flush chain inet %s %s\n' "$NAME" "$c"
    done

    printf 'add set inet %s %s { type ipv4_addr; flags interval; }\n' "$NAME" "$SET4"
    printf 'add set inet %s %s { type ipv6_addr; flags interval; }\n' "$NAME" "$SET6"
    for s in "$SET4" "$SET6"; do
        printf 'flush set inet %s %s\n' "$NAME" "$s"
    done

    # "acme" is not flushed: a renewal may be in progress, and its elements
    # expire on their own. A set from an earlier version has no default
    # timeout and is replaced once.
    def=$(nft list set inet "$NAME" acme 2>/dev/null) || def=""
    if [[ -n $def ]] && ! grep -Eq '^[[:space:]]*timeout 15m' <<< "$def"; then
        printf 'delete set inet %s acme\n' "$NAME"
    fi
    printf 'add set inet %s acme { type inet_service; flags timeout; timeout 15m; }\n' "$NAME"

    if has set inet "$NAME" stamp; then
        printf 'delete set inet %s stamp\n' "$NAME"
    fi
    printf 'add set inet %s stamp { type inet_service; comment "%s"; }\n' "$NAME" "$STAMP"

    awk -v t="inet $NAME $SET4" '{ printf "add element %s { %s }\n", t, $0 }' "$WORK/e4"
    awk -v t="inet $NAME $SET6" '{ printf "add element %s { %s }\n", t, $0 }' "$WORK/e6"

    printf 'add rule inet %s prerouting iif lo accept\n' "$NAME"
    printf 'add rule inet %s prerouting ct state established,related counter accept\n' "$NAME"
    if [[ -n $SSH_EXC ]]; then
        printf 'add rule inet %s prerouting %s counter accept\n' "$NAME" "$SSH_EXC"
    fi
    printf 'add rule inet %s prerouting tcp dport @acme counter accept\n' "$NAME"
    printf 'add rule inet %s prerouting %s%scounter jump in_ports\n' "$NAME" "$SCOPE" "$PORT_MATCH"

    printf 'add rule inet %s in_ports ip saddr { %s } counter accept\n' "$NAME" "$BOGONS4"
    printf 'add rule inet %s in_ports ip6 saddr { %s } counter accept\n' "$NAME" "$BOGONS6"
    if (( ${#T4[@]} )); then
        printf 'add rule inet %s in_ports ip saddr { %s } counter accept\n' "$NAME" "$(join4 "${T4[@]}")"
    fi
    if (( ${#T6[@]} )); then
        printf 'add rule inet %s in_ports ip6 saddr { %s } counter accept\n' "$NAME" "$(join4 "${T6[@]}")"
    fi

    if (( WHITELIST )); then
        printf 'add rule inet %s in_ports ip saddr @%s counter accept\n' "$NAME" "$SET4"
        printf 'add rule inet %s in_ports ip6 saddr @%s counter accept\n' "$NAME" "$SET6"
        printf 'add rule inet %s in_ports counter drop\n' "$NAME"
    else
        printf 'add rule inet %s in_ports ip saddr @%s counter drop\n' "$NAME" "$SET4"
        printf 'add rule inet %s in_ports ip6 saddr @%s counter drop\n' "$NAME" "$SET6"
        printf 'add rule inet %s in_ports counter accept\n' "$NAME"
    fi
}

emit_ruleset > "$WORK/ruleset.nft"

# --------------------------------------------------------------------- P5 ---
if ! nft -c -f "$WORK/ruleset.nft"; then
    KEEP=1
    die "syntax check failed -- nothing applied"
fi

nft -f "$WORK/ruleset.nft"

# --------------------------------------------------------------- certbot ----
certbot_present() {
    command -v certbot >/dev/null 2>&1 || [[ -d /etc/letsencrypt ]]
}

install_hooks() {
    local pre="$HOOKDIR/pre/01-geoblock-open-80-$NAME"
    local post="$HOOKDIR/post/01-geoblock-close-80-$NAME"

    mkdir -p "$HOOKDIR/pre" "$HOOKDIR/post"

    sed "s/__TABLE_NAME__/$NAME/g" > "$pre" <<'PRE_EOF'
#!/usr/bin/env bash
# Generated by nft-geoblock.sh -- do not edit by hand.
set -uo pipefail

TABLE='__TABLE_NAME__'
SET='acme'

if ! nft list table inet "$TABLE" >/dev/null 2>&1; then
    echo "nft-geoblock: table inet $TABLE does not exist, port 80 is not filtered"
    exit 0
fi
if ! nft list set inet "$TABLE" "$SET" >/dev/null 2>&1; then
    echo "nft-geoblock: set $SET missing in table inet $TABLE -- run nft-geoblock.sh again"
    exit 1
fi
if ! nft add element inet "$TABLE" "$SET" '{ 80 timeout 15m }'; then
    echo "nft-geoblock: could not open port 80"
    exit 1
fi
echo "nft-geoblock: port 80 opened for 15 minutes"
PRE_EOF

    sed "s/__TABLE_NAME__/$NAME/g" > "$post" <<'POST_EOF'
#!/usr/bin/env bash
# Generated by nft-geoblock.sh -- do not edit by hand.
set -uo pipefail

TABLE='__TABLE_NAME__'
SET='acme'

if ! nft list table inet "$TABLE" >/dev/null 2>&1; then
    exit 0
fi
nft flush set inet "$TABLE" "$SET" 2>/dev/null || true
echo "nft-geoblock: port 80 closed again"
POST_EOF

    chmod 0755 "$pre" "$post"
}

remove_hooks() {
    rm -f "$HOOKDIR/pre/01-geoblock-open-80-$NAME" \
          "$HOOKDIR/post/01-geoblock-close-80-$NAME"
}

if port_80_affected && certbot_present; then
    install_hooks
else
    remove_hooks
fi

mode=blacklist; (( WHITELIST )) && mode=whitelist
[ "$PROTO" = any ] && PROTO_SHOW="tcp+udp" || PROTO_SHOW=$PROTO
printf '%s: mode=%s proto=%s v4=%s v6=%s trusted=%s ports=%s scope=%s\n' \
    "$NAME" "$mode" "$PROTO_SHOW" "$e4" "$e6" \
    "$(( ${#T4[@]} + ${#T6[@]} ))" "${PORTS:-all}" "$SCOPE_SHOW"