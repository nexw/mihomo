#!/bin/sh
# Linux demo process manager. Run from any current directory.
set -eu
umask 077
cd "$(dirname "$0")"
base=$(pwd -P)
usage() {
    echo 'Usage: ./manage.sh init | {check|run|start|status|logs|stop|restart} [server|client]' >&2
    exit 2
}
[ "$#" -ge 1 ] && [ "$#" -le 2 ] || usage
if [ "$1" = init ]; then
    [ "$#" -eq 1 ] || usage
    [ ! -e demo ] || { echo "demo already exists. Refusing to overwrite." >&2; exit 1; }
    exec python3 ./test-ninja-server.py --init-dir demo
fi
role=${2:-server}
case "$role" in
    server) marker='Ninja[' ;;
    client) marker='Mixed(http+socks) proxy listening at:' ;;
    *) usage ;;
esac
home=$base/demo/$role
binary=$base/mihomo-ninja
config=$home/config.yaml
log=$home/run.log
pidfile=$home/run.pid
[ -f "$config" ] || { echo "Run ./manage.sh init first." >&2; exit 1; }
if [ "$role" = client ] && [ -f "$home/server.crt" ]; then
    export SSL_CERT_FILE="$home/server.crt"
fi
running() {
    [ -f "$pidfile" ] && read -r pid <"$pidfile" || return 1
    case "$pid" in ''|*[!0-9]*|0|1) return 1 ;; esac
    [ "$(readlink "/proc/$pid/exe")" = "$binary" ] || return 1
    printf '%s\0' "$binary" -d "$home" -f "$config" | cmp -s - "/proc/$pid/cmdline"
}
check_config() {
    "$binary" -d "$home" -f "$config" -t
}
stop_process() {
    if ! running; then
        echo "$role is stopped"
        return 0
    fi
    old=$pid
    kill -TERM "$old"
    attempts=0
    while running && [ "$pid" = "$old" ]; do
        attempts=$((attempts + 1))
        [ "$attempts" -le 100 ] || { echo "$role did not stop" >&2; return 1; }
        sleep 0.1
    done
    echo "$role stopped"
}
start_process() {
    if running; then
        echo "$role already running (PID $pid)"
        return 0
    fi
    check_config
    if [ -f "$log" ]; then mv -f "$log" "$log.previous"; fi
    nohup "$binary" -d "$home" -f "$config" </dev/null >"$log" 2>&1 &
    child=$!
    echo "$child" >"$pidfile"
    attempts=0
    while kill -0 "$child" 2>/dev/null; do
        if grep -F "$marker" "$log" | grep -qF 'proxy listening at:' && running; then
            echo "$role started (PID $child)"
            return 0
        fi
        attempts=$((attempts + 1))
        [ "$attempts" -le 150 ] || break
        sleep 0.1
    done
    if running; then stop_process; fi
    echo "Could not verify $role startup. See $log (use log-level info)." >&2
    return 1
}
case "$1" in
    check) check_config ;;
    run) exec "$binary" -d "$home" -f "$config" ;;
    start) start_process ;;
    status) if running; then echo "$role running (PID $pid)"; else echo "$role stopped"; exit 1; fi ;;
    logs) tail -n 60 "$log" ;;
    stop) stop_process ;;
    restart) check_config; stop_process; start_process ;;
    *) usage ;;
esac
