#!/usr/bin/env bash
set -Eeuo pipefail

export LC_ALL=C
mkdir -p /hasil /run/sshd
chmod 755 /hasil

server_ip=172.30.13.20
client_ip=172.30.13.10
network=bridge
if ip netns add ssh-server; then
    ip netns add ssh-client
    ip link add pqssh-net type bridge
    ip link set pqssh-net up
    for endpoint in ssh-server ssh-client; do
        ip link add "${endpoint}-br" type veth peer name eth0 netns "$endpoint"
        ip link set "${endpoint}-br" master pqssh-net
        ip link set "${endpoint}-br" up
        ip -n "$endpoint" link set lo up
        ip -n "$endpoint" link set eth0 up
    done
    ip -n ssh-server addr add "$server_ip/24" dev eth0
    ip -n ssh-client addr add "$client_ip/24" dev eth0
    server=(ip netns exec ssh-server)
    client=(ip netns exec ssh-client)
    capture_interface=eth0
else
    network=loopback
    if ip addr add "$server_ip/24" dev lo; then
        ip addr add "$client_ip/24" dev lo
    else
        server_ip=127.30.13.20
        client_ip=127.30.13.10
    fi
    server=()
    client=()
    capture_interface=lo
fi

temporary=$(mktemp -d)
capture_pid=
cleanup() {
    if [[ -n $capture_pid ]] && kill -INT "$capture_pid" 2>/dev/null; then
        wait "$capture_pid" 2>/dev/null || true
    fi
    if [[ -f $temporary/sshd.pid ]]; then
        kill "$(cat "$temporary/sshd.pid")" 2>/dev/null || true
    fi
    rm -rf -- "$temporary"
}
trap cleanup EXIT
trap 'printf "Lab failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2; cat /hasil/lingkungan.log /hasil/server.log 2>/dev/null || true' ERR

ssh-keygen -A
useradd -m -s /bin/bash mahasiswa
LAB_PASSWORD=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
export LAB_PASSWORD
printf 'mahasiswa:%s\n' "$LAB_PASSWORD" | chpasswd
cat > "$temporary/askpass" <<'EOF'
#!/bin/sh
printf '%s\n' "$LAB_PASSWORD"
EOF
chmod 700 "$temporary/askpass"
export SSH_ASKPASS="$temporary/askpass" SSH_ASKPASS_REQUIRE=force

cat > "$temporary/sshd_config" <<EOF
Include /etc/ssh/sshd_config.d/*.conf
ListenAddress $server_ip
Port 22
PidFile $temporary/sshd.pid
HostKey /etc/ssh/ssh_host_ed25519_key
PasswordAuthentication yes
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers mahasiswa
EOF
sshd=(/usr/sbin/sshd -f "$temporary/sshd_config")
"${server[@]}" "${sshd[@]}" -t
"${server[@]}" "${sshd[@]}" -E /hasil/server.log

# Pin the ED25519 key obtained directly from the server's console.
printf '%s %s\n' "$server_ip" "$(cut -d ' ' -f 1,2 /etc/ssh/ssh_host_ed25519_key.pub)" > "$temporary/known_hosts"
{
    date --iso-8601=seconds
    cat /etc/os-release
    printf 'mode=%s\nclient=%s\nserver=%s\ninterface=%s\n' "$network" "$client_ip" "$server_ip" "$capture_interface"
    if [[ $network == bridge ]]; then
        "${client[@]}" ip -brief -4 address show eth0
        "${server[@]}" ip -brief -4 address show eth0
        ip -brief link show pqssh-net
    else
        ip -brief -4 address show lo
    fi
    "${server[@]}" ss -lntp
    ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
    "${client[@]}" ping -I "$client_ip" -c 4 "$server_ip"
    "${client[@]}" ssh -V
    "${client[@]}" ssh -Q kex | grep -E 'curve25519|mlkem|sntrup'
    "${server[@]}" "${sshd[@]}" -T | grep '^kexalgorithms '
} > /hasil/lingkungan.log 2>&1

algorithms=(curve25519-sha256 sntrup761x25519-sha512 mlkem768x25519-sha256)
names=(classical ntru mlkem)
printf 'phase\talgorithm\texit_status\n' > /hasil/koneksi.tsv
connect() {
    local phase=$1 algorithm=$2 log=$3 status=0
    "${client[@]}" ssh -F /dev/null -v -b "$client_ip" \
        -o ConnectTimeout=5 -o StrictHostKeyChecking=yes \
        -o "UserKnownHostsFile=$temporary/known_hosts" \
        -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 \
        -o "KexAlgorithms=$algorithm" "mahasiswa@$server_ip" true \
        </dev/null > "$log" 2>&1 || status=$?
    sed -i 's/\r$//' "$log"
    printf '%s\t%s\t%s\n' "$phase" "$algorithm" "$status" >> /hasil/koneksi.tsv

    if [[ $phase == sesudah && $algorithm != mlkem768x25519-sha256 ]]; then
        if [[ $status == 255 ]] && grep -F 'no matching key exchange method found. Their offer: mlkem768x25519-sha256' "$log"; then
            return
        fi
    else
        if [[ $status == 0 ]] && grep -Fx "debug1: kex: algorithm: $algorithm" "$log" && grep -F 'using "password"' "$log"; then
            return
        fi
    fi
    cat "$log" >&2
    return 1
}

for i in "${!algorithms[@]}"; do
    connect sebelum "${algorithms[i]}" "/hasil/sebelum-${names[i]}.log"
done

mkdir -p /hasil/ulangan
for round in {1..5}; do
    for offset in "${!algorithms[@]}"; do
        # Rotate the order so each method runs at different positions.
        i=$(( (offset + round - 1) % ${#algorithms[@]} ))
        archive=/hasil/ulangan/${names[i]}-$round.pcap
        if [[ $round == 1 ]]; then
            archive=/hasil/${names[i]}.pcap
        fi
        capture_log="$temporary/tcpdump.log"
        "${server[@]}" tcpdump --immediate-mode -i "$capture_interface" -Z root -s 0 -U -c 16 \
            -w "$archive" tcp port 22 2> "$capture_log" &
        capture_pid=$!
        for attempt in {1..50}; do
            if grep -q 'listening on' "$capture_log"; then
                break
            fi
            kill -0 "$capture_pid"
            sleep 0.02
        done
        grep -q 'listening on' "$capture_log"
        connect "capture-$round" "${algorithms[i]}" "$temporary/client.log"
        wait "$capture_pid"
        capture_pid=
        test -s "$archive"
    done
done

printf '%s\n' 'KexAlgorithms mlkem768x25519-sha256' > /etc/ssh/sshd_config.d/00-pqc.conf
"${server[@]}" "${sshd[@]}" -t
"${server[@]}" "${sshd[@]}" -T | grep -Fx 'kexalgorithms mlkem768x25519-sha256' > /hasil/kebijakan.log
kill -HUP "$(cat "$temporary/sshd.pid")"
for attempt in {1..50}; do
    if grep -q 'Received SIGHUP' /hasil/server.log && [[ $(grep -c 'Server listening' /hasil/server.log) == 2 ]]; then
        break
    fi
    sleep 0.02
done
grep -F 'Received SIGHUP' /hasil/server.log >> /hasil/kebijakan.log
for i in "${!algorithms[@]}"; do
    connect sesudah "${algorithms[i]}" "/hasil/sesudah-${names[i]}.log"
done
