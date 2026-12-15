#!/usr/bin/env bash
# Test ps2client against tests/fake_ps2link.c (Linux only).
#
# ps2client and ps2link both use UDP port 0x4712, so the fake runs in its own
# network namespace (10.0.0.2), linked by a veth pair to the client's
# (10.0.0.1). Both are unprivileged user namespaces; no root needed.
#
#   tests/run-tests.sh [path/to/ps2client]

set -u
HERE=$(cd "$(dirname "$0")" && pwd)
CLIENT=$(realpath "${1:-$HERE/../bin/ps2client}")

if [ -z "${PS2CLIENT_TEST_NS:-}" ]; then
    exec unshare -rn env PS2CLIENT_TEST_NS=1 "$0" "$CLIENT"
fi

unset PS2HOSTNAME
ip link set lo up

WORK=$(mktemp -d)
trap 'stop_fake; rm -rf "$WORK"' EXIT
cd "$WORK"
FAKE_PID=

start_fake() {
    # The link goes away with the namespace of the previous fake.
    ip link del veth0 2>/dev/null
    ip link add veth0 type veth peer name veth1
    ip addr add 10.0.0.1/24 dev veth0
    ip link set veth0 up
    # shellcheck disable=SC2016 # $0 and $@ expand in the inner shell
    unshare -n sh -c '
        while ! ip link show veth1 >/dev/null 2>&1; do sleep 0.02; done
        ip link set lo up; ip addr add 10.0.0.2/24 dev veth1; ip link set veth1 up
        exec "$0" --bind 10.0.0.2 "$@"' "$HERE/../bin/fake_ps2link" "$@" &
    FAKE_PID=$!
    # Move the link only once the child has its own namespace.
    while [ "$(readlink /proc/$FAKE_PID/ns/net)" = "$(readlink /proc/self/ns/net)" ]; do sleep 0.01; done
    ip link set veth1 netns "$FAKE_PID"
    # Wait until it accepts connections. A plain connect, so that no command
    # reaches the fake before the test does.
    for _ in $(seq 100); do
        (exec 3<>/dev/tcp/10.0.0.2/18193) 2>/dev/null && return 0
        sleep 0.05
    done
    echo "fake ps2link did not start" >&2
    exit 1
}

stop_fake() {
    [ -n "$FAKE_PID" ] && kill "$FAKE_PID" 2>/dev/null && wait "$FAKE_PID" 2>/dev/null
    FAKE_PID=
}

PASS=0 FAIL=0
# Monotonic milliseconds; the wall clock can be adjusted during a run.
now_ms() { awk '{ printf "%d", $1 * 1000 }' /proc/uptime; }
# check <name> <expected status> <command...>: runs the client, keeps
# stdout/stderr in $OUT/$ERR and its run time (ms) in $MS.
check() {
    local name=$1 want=$2 start; shift 2
    start=$(now_ms)
    "$CLIENT" "$@" > out.txt 2> err.txt
    local rc=$?
    MS=$(( $(now_ms) - start ))
    OUT=$(cat out.txt) ERR=$(cat err.txt)
    if [ "$rc" = "$want" ]; then
        PASS=$((PASS + 1)); echo "PASS $name (status $rc, ${MS} ms)"
    else
        FAIL=$((FAIL + 1)); echo "FAIL $name: status $rc, want $want"; echo "  stdout: $OUT"; echo "  stderr: $ERR"
    fi
}
expect() { # expect <name> <condition...>
    local name=$1; shift
    if "$@"; then PASS=$((PASS + 1)); echo "PASS $name"; else FAIL=$((FAIL + 1)); echo "FAIL $name"; echo "  stdout: $OUT"; echo "  stderr: $ERR"; fi
}

H=(-h 10.0.0.2)

# --- without ps2link
check "ping, connection refused" 69 -h 127.0.0.1 -t 1 ping
expect "ping fails fast when refused" test "$MS" -lt 500
check "execee, nothing listening" 69 "${H[@]}" -t 5 execee host:x.elf
expect "error on stderr, stdout empty" test -z "$OUT" -a -n "$ERR"

# --- usage errors
check "unknown command" 64 "${H[@]}" frobnicate
check "missing arguments" 64 "${H[@]}" dumpmem 0x100000
check "bad register type" 64 "${H[@]}" dumpreg eeregs x.bin
check "-e without marker" 64 "${H[@]}" -e
check "arguments too long" 64 "${H[@]}" execee host:x.elf "$(printf 'a%.0s' $(seq 300))"
PS2HOSTNAME=1.1.l.1 check "invalid PS2HOSTNAME" 69 ping
expect "invalid hostname has an error, not a crash" test -n "$ERR"

start_fake

check "ping" 0 "${H[@]}" -t 2 ping
expect "ping reports round trip" grep -q "answered in" out.txt
check "ping, no answer" 69 -h 10.0.0.99 -t 1 ping
expect "ping gives up after -t" test "$MS" -ge 990 -a "$MS" -lt 2500

# --- the marker ends the run with its status
printf 'print hello\nprint @@END@@ status=3\nsleep 5\nprint late\n' > status.elf
check "marker status" 3 "${H[@]}" -t 10 -e @@END@@ execee host:status.elf one two
expect "output before marker" grep -q "^hello$" out.txt
expect "arguments passed" grep -q "^fake: args one two$" out.txt
expect "exits at the marker" test "$MS" -lt 3000
expect "nothing after the marker" bash -c '! grep -q late out.txt'

printf 'print @@END@@\n' > nostatus.elf
check "marker without status" 0 "${H[@]}" -t 10 -e @@END@@ execee host:nostatus.elf

# --- console packets are not null-terminated
printf 'raw 1024 A\nraw 10 B\nraw 1500 C\nprint\nprint @@END@@ status=0\n' > raw.elf
check "console packets" 0 "${H[@]}" -t 10 -e @@END@@ execee host:raw.elf
expect "exact console bytes, packets over 1 KB too" test "$(grep -c '^A\{1024\}B\{10\}C\{1500\}$' out.txt)" = 1

# --- ps2link going away
printf 'print bye\nclose\n' > close.elf
check "connection closed" 74 "${H[@]}" -t 10 -e @@END@@ execee host:close.elf
expect "closed: fast" test "$MS" -lt 3000
expect "closed: console kept" grep -q "^bye$" out.txt
check "connection closed, no marker option" 74 "${H[@]}" -t 10 execee host:close.elf

# --- output is written as it comes in, so a killed client loses nothing
printf 'print early\nsleep 10\n' > early.elf
"$CLIENT" "${H[@]}" -t 20 execee host:early.elf > early.txt 2>&1 &
CPID=$!
sleep 1.5
kill -TERM $CPID; wait $CPID 2>/dev/null
OUT=$(cat early.txt) ERR=
expect "unbuffered output survives kill" grep -q "^early$" early.txt

# --- idle timeout
printf 'print quiet\nsleep 10\n' > quiet.elf
check "idle timeout before marker" 124 "${H[@]}" -t 1 -e @@END@@ execee host:quiet.elf
check "idle timeout without -e" 0 "${H[@]}" -t 1 execee host:quiet.elf
expect "idle timeout waits" test "$MS" -ge 990

# --- host: file serving with big reads
head -c 300000 /dev/urandom > blob.bin
printf 'readback blob.bin\nprint @@END@@ status=0\n' > readback.elf
check "big host: read" 0 "${H[@]}" -t 10 -e @@END@@ execee host:readback.elf
expect "readback size and crc" grep -q "^readback 300000 $("$HERE/../bin/crc32" blob.bin)$" out.txt

# --- a host: file opened for reading and writing (PS2 flags 3) can be read,
# and is not truncated
printf 'rdwrback blob.bin\nprint @@END@@ status=0\n' > rdwr.elf
check "host: read of a read-write file" 0 "${H[@]}" -t 10 -e @@END@@ execee host:rdwr.elf
expect "read-write: size and crc" grep -q "^rdwrback 300000 $("$HERE/../bin/crc32" blob.bin)$" out.txt

# --- second client
"$CLIENT" "${H[@]}" -t 5 listen > /dev/null 2>&1 &
LISTENER=$!
sleep 0.5
check "console port in use" 75 "${H[@]}" -t 5 -e @@END@@ execee host:nostatus.elf
expect "port in use: clear message" grep -q "another ps2client" err.txt
kill $LISTENER; wait $LISTENER 2>/dev/null

# --- reset needs neither console nor request connection
check "reset" 0 "${H[@]}" reset

# --- ps2link not ready right after accepting
stop_fake
start_fake --ignore-dumpreg 1
check "handshake retries" 0 "${H[@]}" -t 10 -e @@END@@ execee host:nostatus.elf
expect "retried after 1 s" test "$MS" -ge 990
stop_fake

start_fake --max-dumpreg 1
check "health needs two EE round trips" 69 "${H[@]}" -t 1 health
expect "health reports first successful round trip" grep -q "round trip 1/2 OK" out.txt
expect "health rejects missing second EE response" grep -q "round trip 2/2 FAILED" err.txt
stop_fake

# --- console output sent directly to registered clients
start_fake --direct
check "direct console" 3 "${H[@]}" -t 10 -e @@END@@ execee host:status.elf one
expect "direct: each line once" test "$(grep -c '^hello$' out.txt)" = 1
"$CLIENT" "${H[@]}" console > second.txt 2>&1 &
LISTENER=$!
sleep 0.3
check "direct: a second client" 3 "${H[@]}" -t 10 -e @@END@@ execee host:status.elf two
expect "direct: both get the output" test "$(grep -c '^hello$' out.txt)$(grep -c '^hello$' second.txt)" = 11
expect "direct: registration is not printed" test "$(head -c 6 second.txt)" = "fake: "
kill $LISTENER; wait $LISTENER 2>/dev/null
check "direct: renewing is not activity" 124 "${H[@]}" -t 3 -e @@END@@ execee host:/dev/null
printf 'sleep 12\nprint late\nprint @@END@@ status=0\n' > late.elf
check "direct: stays registered" 0 "${H[@]}" -t 20 -e @@END@@ execee host:late.elf
stop_fake

# The same from behind a NAT that only lets replies in, like WSL has: this
# namespace is the router, the client runs in another one.
if command -v iptables >/dev/null || [ -x /sbin/iptables ]; then
    PATH=$PATH:/sbin:/usr/sbin
    unshare -n sleep 300 &
    INSIDE=$!
    while [ "$(readlink /proc/$INSIDE/ns/net)" = "$(readlink /proc/self/ns/net)" ]; do sleep 0.01; done
    ip link add nat0 type veth peer name nat1
    ip link set nat1 netns $INSIDE
    ip addr add 172.31.0.1/24 dev nat0; ip link set nat0 up
    nsenter -t $INSIDE -n sh -c 'ip link set lo up; ip addr add 172.31.0.2/24 dev nat1; ip link set nat1 up; ip route add default via 172.31.0.1'
    printf '#!/bin/sh\nexec nsenter -t %s -n "%s" "$@"\n' "$INSIDE" "$CLIENT" > natclient; chmod +x natclient
    echo 1 > /proc/sys/net/ipv4/ip_forward
    DIRECT_CLIENT=$CLIENT CLIENT=./natclient
    start_fake
    iptables -t nat -A POSTROUTING -s 172.31.0.0/24 -o veth0 -j MASQUERADE
    check "nat: no console from an old ps2link" 124 "${H[@]}" -t 2 -e @@END@@ execee host:status.elf
    expect "nat: nothing gets through" test -z "$OUT"
    stop_fake
    start_fake --direct
    check "nat: direct console" 3 "${H[@]}" -t 10 -e @@END@@ execee host:status.elf
    expect "nat: output" grep -q '^hello$' out.txt
    check "nat: long packets" 0 "${H[@]}" -t 10 -e @@END@@ execee host:raw.elf
    expect "nat: all bytes" test "$(grep -c '^A\{1024\}B\{10\}C\{1500\}$' out.txt)" = 1
    stop_fake
    CLIENT=$DIRECT_CLIENT
    kill $INSIDE; wait $INSIDE 2>/dev/null
else
    echo "SKIP console through a NAT (no iptables)"
fi

# --- finding ps2link with mDNS
MAC=00041f123456
start_fake
check "list, none found" 69 -t 1 list
expect "list: error on stderr, stdout empty" test -z "$OUT" -a -n "$ERR"
check "no hostname, none found" 69 ping
nsenter -t "$FAKE_PID" -n "$HERE/../bin/fake_mdns" 10.0.0.2 $MAC 10.0.0.2 v1.9.1 00041fabcdef 10.0.0.3 latest &
MDNS_PID=$!
sleep 0.2
check "list" 0 -t 1 list
expect "list shows each ps2 once" test "$(echo "$OUT" | wc -l)" = 3
expect "list shows mac, ip and version" grep -Eq "^$MAC +10\.0\.0\.2 +v1\.9\.1$" out.txt
expect "list shows the second ps2" grep -Eq "^00041fabcdef +10\.0\.0\.3 +latest$" out.txt
check "no hostname: first ps2 found" 0 ping
expect "tells which one on stderr only" test "$ERR" = "Using PS2 $MAC (10.0.0.2)" -a -z "$(grep Using out.txt)"
expect "does not wait for others" test "$MS" -lt 1000
check "mac as hostname" 0 -h 00:04:1F:12:34:56 ping
PS2HOSTNAME=$MAC check "mac as PS2HOSTNAME" 0 ping
check "the other mac" 69 -h 00041fabcdef -t 1 ping
expect "the other mac has the other address" grep -q "10\.0\.0\.3" err.txt
check "unknown mac" 69 -h 00041f000000 ping
check "no hostname: execee" 0 -t 10 -e @@END@@ execee host:nostatus.elf
check "no hostname: health" 0 health
kill $MDNS_PID; wait $MDNS_PID 2>/dev/null
stop_fake

echo "passed $PASS, failed $FAIL"
[ "$FAIL" = 0 ]
