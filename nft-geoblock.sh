#!/usr/bin/env bash
#
# nft-geoblock.sh -- Länder-IP-Bereiche in nftables-Sets laden und filtern.
#
# usage: nft-geoblock.sh [-n name] [-p ports] [-P proto] [-t trusted] [-w] [-s] CC [...]
#        nft-geoblock.sh [-n name] --check IP
#        nft-geoblock.sh [-t trusted] --list CC [...]
#
#   -n name    Tabellenname (Default: geoip). Setnamen: <name>, <name>6, acme
#   -p ports   Ports/Bereiche, kommagetrennt, z.B. 80,443 oder 1000-2000.
#              Ohne -p wird der gesamte Verkehr gefiltert.
#   -P proto   any (Default: tcp+udp), tcp oder udp
#   -t trusted Adressen/CIDRs, die nie gefiltert werden. Wiederholbar,
#              Einträge kommagetrennt.
#   -w         Whitelist-Modus (Default: Blacklist)
#   -s         Port 22 (SSH) darf gefiltert werden
#   --list     Präfixe ausgeben (IPv4 zuerst, dann IPv6), nichts anwenden,
#              kein root nötig
#   --check IP Prüfen, ob IP in den geladenen Sets liegt (braucht python3)
#
# Datenquellen
#   IPv4  https://www.ipdeny.com/ipblocks/data/countries/<cc>.zone
#   IPv6  https://www.ipdeny.com/ipv6/ipaddresses/blocks/<cc>.zone
#   Beide im selben Lauf, damit v4 und v6 denselben Stand haben. Kein Cache.
#
# Prüfungen -- das Regelwerk wird erst nach allen Prüfungen geladen:
#   P1  Netzwerk- oder Serverfehler beim Download   -> nichts angewendet
#   P2  das IPv4-Set bliebe leer                    -> nichts angewendet
#   P3  nft -c lehnt das Regelwerk ab                -> nichts angewendet
#   HTTP 404 ist kein Fehler: bei IPv4 heißt es "dieses Land gibt es nicht",
#   bei IPv6 "dieses Land hat keinen IPv6-Raum"; die Antwort wird übersprungen.
#
# Das Script engt ein bestehendes Regelwerk nur ein, es weicht es nie auf:
# nftables wertet jede Basiskette desselben Hooks unabhängig aus, und ein Drop
# gewinnt gegen ein Accept einer anderen Kette. Die Accept-Regeln in dieser
# Tabelle sind deshalb kein Zugriff, sondern nur ein vorzeitiges Verlassen der
# Kette. Auf einem Host mit "policy drop" entscheidet weiterhin dessen eigene
# Firewall, was durchkommt.
#
# Kette "in_ports" wird aus input und forward angesprungen. Der Port-Filter
# (-p) gilt in beiden Pfaden; mangle (-150) liegt vor dstnat (-100), es wird
# also der Port gefiltert, den der Client gewählt hat, nicht ein DNAT-Ziel.
#
# Certbot: betrifft -p Port 80 (oder fehlt -p), werden Renewal-Hooks
# geschrieben. Sie legen ein Element im Set "acme" ab, das nach 15 Minuten von
# selbst abläuft. Existiert die Tabelle nicht, ist Port 80 nicht gefiltert und
# der Hook meldet Erfolg. Hooks werden entfernt, wenn Port 80 nicht mehr
# betroffen ist.

set -euo pipefail

PROG=${0##*/}
NAME=geoip
PORTS=""
PROTO=any
WHITELIST=0
SSH_PROTECTED=1
LIST=0
CHECK_IP=""
TRUSTED=()
CCS=()

BASE4=https://www.ipdeny.com/ipblocks/data/countries
BASE6=https://www.ipdeny.com/ipv6/ipaddresses/blocks

# Öffentlich geroutete Adressen sind das Ziel; diese Bereiche sind lokal und
# werden nie gefiltert (Docker-Bridges, LAN, Link-Local, Benchmark-Netze).
BOGONS4="10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15"
BOGONS6="::1/128, fc00::/7, fe80::/10"

HOOKDIR=/etc/letsencrypt/renewal-hooks

WORK=$(mktemp -d)
KEEP=0

cleanup() {
    if (( KEEP )); then
        printf '%s: generiertes Regelwerk liegt in %s\n' "$PROG" "$WORK/ruleset.nft" >&2
    else
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT

die() { printf '%s: %s\n' "$PROG" "$*" >&2; exit 1; }

usage() {
    cat >&2 <<EOF
usage: $PROG [-n name] [-p ports] [-P proto] [-t trusted] [-w] [-s] CC [...]
       $PROG [-n name] --check IP
       $PROG [-t trusted] --list CC [...]
EOF
    exit 2
}

while [[ $# -gt 0 ]]; do
    case $1 in
        -n)        [[ $# -ge 2 ]] || usage; NAME=$2;       shift 2 ;;
        -p)        [[ $# -ge 2 ]] || usage; PORTS=$2;      shift 2 ;;
        -P)        [[ $# -ge 2 ]] || usage; PROTO=$2;      shift 2 ;;
        -t)        [[ $# -ge 2 ]] || usage; TRUSTED+=("$2"); shift 2 ;;
        -w)        WHITELIST=1;                            shift   ;;
        -s)        SSH_PROTECTED=0;                        shift   ;;
        --list)    LIST=1;                                 shift   ;;
        --check)   [[ $# -ge 2 ]] || usage; CHECK_IP=$2;    shift 2 ;;
        -h|--help) usage ;;
        --)        shift; while [[ $# -gt 0 ]]; do CCS+=("$1"); shift; done ;;
        -*)        die "unknown option: $1" ;;
        *)         CCS+=("$1"); shift ;;
    esac
done

[[ $NAME =~ ^[A-Za-z0-9_]+$ ]] || die "invalid table name '$NAME'"
case $PROTO in
    any|tcp|udp) ;;
    *) die "invalid protocol '$PROTO' (any, tcp, udp)" ;;
esac

SET4=$NAME
SET6=${NAME}6

# --------------------------------------------------------------- Länder ----
if (( ${#CCS[@]} > 0 )); then
    for cc in "${!CCS[@]}"; do
        CCS[$cc]=${CCS[$cc]^^}
        [[ ${CCS[$cc]} =~ ^[A-Z]{2}$ ]] || die "invalid country code '${CCS[$cc]}'"
    done
    CCS=($(printf '%s\n' "${CCS[@]}" | sort -u))
fi
require_ccs() { (( ${#CCS[@]} )) || usage; }

# ------------------------------------------------------------- trusted ------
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

# ---------------------------------------------------------------- Ports -----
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

# ------------------------------------------------------------- Downloads ----
# http_get URL DATEI
#   0 = 200, 1 = 404, 2 = alles andere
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

fetch_countries() {
    local cc rc lines4 lines6
    : > "$WORK/e4"
    : > "$WORK/e6"
    for cc in "${CCS[@]}"; do
        rc=0
        http_get "$BASE4/${cc,,}.zone" "$WORK/z4" || rc=$?
        case $rc in
            2) die "download failed for $cc -- nothing applied" ;;
            1) printf '%s: country %s has no IPv4 data at ipdeny, skipping\n' "$PROG" "$cc" >&2
               continue ;;
        esac
        lines4=$(awk '/^[0-9]/ { print $1 }' "$WORK/z4" | tee -a "$WORK/e4" | wc -l)
        (( lines4 > 0 )) || die "no IPv4 prefixes returned for $cc -- nothing applied"

        rc=0
        http_get "$BASE6/${cc,,}.zone" "$WORK/z6" || rc=$?
        case $rc in
            2) die "download failed for $cc (IPv6) -- nothing applied" ;;
            1) continue ;;
        esac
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
    command -v curl >/dev/null || die "curl not installed"
    fetch_countries
    cat "$WORK/e4" "$WORK/e6"
    exit 0
fi

# ------------------------------------------------------------------ Setup ---
[[ $EUID -eq 0 ]]           || die "must be run as root"
command -v nft  >/dev/null  || die "nft not installed"
command -v curl >/dev/null  || die "curl not installed"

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

# ------------------------------------------------------------ Regelwerk -----
require_ccs
fetch_countries

e4=$(wc -l < "$WORK/e4")
e6=$(wc -l < "$WORK/e6")
(( e4 > 0 )) || die "IPv4 set would be empty -- nothing applied"
if (( WHITELIST && e6 == 0 )); then
    printf '%s: warning: no IPv6 space for the selected countries, whitelist mode drops all IPv6\n' "$PROG" >&2
fi

join4() {
    local out="" x
    for x in "$@"; do out+="${out:+, }$x"; done
    printf '%s' "$out"
}

emit_ruleset() {
    local c s
    printf 'add table inet %s\n' "$NAME"
    printf 'add set inet %s %s { type ipv4_addr; flags interval; }\n' "$NAME" "$SET4"
    printf 'add set inet %s %s { type ipv6_addr; flags interval; }\n' "$NAME" "$SET6"
    printf 'add set inet %s acme { type inet_service; flags timeout; }\n' "$NAME"
    printf 'add chain inet %s input { type filter hook input priority mangle; policy accept; }\n' "$NAME"
    printf 'add chain inet %s in_ports\n' "$NAME"
    printf 'add chain inet %s forward { type filter hook forward priority mangle; policy accept; }\n' "$NAME"
    for c in input in_ports forward; do
        printf 'flush chain inet %s %s\n' "$NAME" "$c"
    done
    for s in "$SET4" "$SET6" acme; do
        printf 'flush set inet %s %s\n' "$NAME" "$s"
    done

    awk -v t="inet $NAME $SET4" '{ printf "add element %s { %s }\n", t, $0 }' "$WORK/e4"
    awk -v t="inet $NAME $SET6" '{ printf "add element %s { %s }\n", t, $0 }' "$WORK/e6"

    printf 'add rule inet %s input iif lo accept\n' "$NAME"
    printf 'add rule inet %s input ct state established,related counter accept\n' "$NAME"
    if [[ -n $SSH_EXC ]]; then
        printf 'add rule inet %s input %s counter accept\n' "$NAME" "$SSH_EXC"
    fi
    printf 'add rule inet %s input tcp dport @acme counter accept\n' "$NAME"
    printf 'add rule inet %s input %scounter jump in_ports\n' "$NAME" "$PORT_MATCH"

    printf 'add rule inet %s forward ct state established,related counter accept\n' "$NAME"
    printf 'add rule inet %s forward %scounter jump in_ports\n' "$NAME" "$PORT_MATCH"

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

# ------------------------------------------------------------------- P3 -----
if ! nft -c -f "$WORK/ruleset.nft"; then
    KEEP=1
    die "syntax check failed -- nothing applied"
fi

nft -f "$WORK/ruleset.nft"

# --------------------------------------------------------------- Certbot ----
certbot_present() {
    command -v certbot >/dev/null 2>&1 || [[ -d /etc/letsencrypt ]]
}

install_hooks() {
    local pre="$HOOKDIR/pre/01-geoblock-open-80-$NAME"
    local post="$HOOKDIR/post/01-geoblock-close-80-$NAME"

    mkdir -p "$HOOKDIR/pre" "$HOOKDIR/post"

    sed "s/__TABLE_NAME__/$NAME/g" > "$pre" <<'PRE_EOF'
#!/usr/bin/env bash
# Erzeugt von nft-geoblock.sh -- nicht von Hand ändern.
set -uo pipefail

TABLE='__TABLE_NAME__'
SET='acme'

if ! nft list table inet "$TABLE" >/dev/null 2>&1; then
    echo "nft-geoblock: Tabelle inet $TABLE existiert nicht, Port 80 ist nicht gefiltert"
    exit 0
fi
if ! nft list set inet "$TABLE" "$SET" >/dev/null 2>&1; then
    echo "nft-geoblock: Set $SET fehlt in Tabelle inet $TABLE -- nft-geoblock.sh erneut ausführen"
    exit 1
fi
if ! nft add element inet "$TABLE" "$SET" '{ 80 timeout 15m }'; then
    echo "nft-geoblock: Port 80 konnte nicht geöffnet werden"
    exit 1
fi
echo "nft-geoblock: Port 80 für 15 Minuten geöffnet"
PRE_EOF

    sed "s/__TABLE_NAME__/$NAME/g" > "$post" <<'POST_EOF'
#!/usr/bin/env bash
# Erzeugt von nft-geoblock.sh -- nicht von Hand ändern.
set -uo pipefail

TABLE='__TABLE_NAME__'
SET='acme'

if ! nft list table inet "$TABLE" >/dev/null 2>&1; then
    exit 0
fi
nft flush set inet "$TABLE" "$SET" 2>/dev/null || true
echo "nft-geoblock: Port 80 wieder geschlossen"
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
printf '%s: mode=%s proto=%s v4=%s v6=%s trusted=%s ports=%s\n' \
    "$NAME" "$mode" "$PROTO_SHOW" "$e4" "$e6" \
    "$(( ${#T4[@]} + ${#T6[@]} ))" "${PORTS:-all}"
