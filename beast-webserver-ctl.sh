#!/bin/sh
# Process management script for beast-webserver (start, stop, restart, status).
#
# Usage:
#   beast-webserver-ctl.sh {start|stop|restart|status} [CONFIG] [options]
#
# Options:
#   -c, --config FILE      Path to server.conf
#   -b, --bin PATH         Path to beast-webserver binary
#   -p, --pidfile PATH     Path to PID file
#   -l, --logfile PATH     Path to log file (stderr/stdout redirect)
#   -t, --timeout SECONDS  Graceful stop timeout before SIGKILL (default: 15)
#   -h, --help             Show this help message
#
# Environment variables:
#   BEAST_BIN, BEAST_CONFIG, BEAST_PIDFILE, BEAST_LOGFILE, BEAST_STOP_TIMEOUT
set -eu

SCRIPT_DIR="$(CDPATH= cd "$(dirname "$0")" && pwd)"

BIN="${BEAST_BIN:-}"
CONFIG="${BEAST_CONFIG:-}"
PIDFILE="${BEAST_PIDFILE:-}"
LOGFILE="${BEAST_LOGFILE:-}"
STOP_TIMEOUT="${BEAST_STOP_TIMEOUT:-15}"
ACTION=""

usage() {
  cat <<'EOF' >&2
Usage: beast-webserver-ctl.sh {start|stop|restart|status} [CONFIG] [options]

Commands:
  start     Start beast-webserver in the background
  stop      Stop the running beast-webserver process (SIGTERM, then SIGKILL)
  restart   Stop and start beast-webserver
  status    Show whether beast-webserver is running (exit 0 if running, 3 if stopped)

Options:
  -c, --config FILE      Path to server.conf
  -b, --bin PATH         Path to beast-webserver executable
  -p, --pidfile PATH     Path to PID file
  -l, --logfile PATH     Path to log file
  -t, --timeout SECONDS  Stop timeout in seconds (default: 15)
  -h, --help             Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    start|stop|restart|status)
      if [ -n "$ACTION" ]; then
        echo "beast-webserver-ctl: unexpected command: $1" >&2
        usage
        exit 2
      fi
      ACTION="$1"
      shift
      ;;
    -c|--config)
      [ "$#" -ge 2 ] || { echo "beast-webserver-ctl: $1 requires a value" >&2; exit 2; }
      CONFIG="$2"
      shift 2
      ;;
    -b|--bin)
      [ "$#" -ge 2 ] || { echo "beast-webserver-ctl: $1 requires a value" >&2; exit 2; }
      BIN="$2"
      shift 2
      ;;
    -p|--pidfile)
      [ "$#" -ge 2 ] || { echo "beast-webserver-ctl: $1 requires a value" >&2; exit 2; }
      PIDFILE="$2"
      shift 2
      ;;
    -l|--logfile)
      [ "$#" -ge 2 ] || { echo "beast-webserver-ctl: $1 requires a value" >&2; exit 2; }
      LOGFILE="$2"
      shift 2
      ;;
    -t|--timeout)
      [ "$#" -ge 2 ] || { echo "beast-webserver-ctl: $1 requires a value" >&2; exit 2; }
      STOP_TIMEOUT="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "beast-webserver-ctl: unknown option: $1" >&2
      usage
      exit 2
      ;;
    *)
      if [ -z "$CONFIG" ]; then
        CONFIG="$1"
        shift
      else
        echo "beast-webserver-ctl: unexpected argument: $1" >&2
        usage
        exit 2
      fi
      ;;
  esac
done

if [ -z "$ACTION" ]; then
  usage
  exit 2
fi

case "$STOP_TIMEOUT" in
  ''|*[!0-9]*|0)
    echo "beast-webserver-ctl: invalid timeout: $STOP_TIMEOUT" >&2
    exit 2
    ;;
esac

if [ -z "$BIN" ]; then
  if [ -x "$SCRIPT_DIR/build/beast-webserver" ]; then
    BIN="$SCRIPT_DIR/build/beast-webserver"
  elif [ -x "$SCRIPT_DIR/beast-webserver" ]; then
    BIN="$SCRIPT_DIR/beast-webserver"
  elif command -v beast-webserver >/dev/null 2>&1; then
    BIN="$(command -v beast-webserver)"
  else
    BIN="$SCRIPT_DIR/build/beast-webserver"
  fi
fi

if [ -z "$CONFIG" ]; then
  if [ -f "$SCRIPT_DIR/example/server.conf" ]; then
    CONFIG="$SCRIPT_DIR/example/server.conf"
  else
    CONFIG="/etc/beast-webserver/server.conf"
  fi
fi

if [ -z "$PIDFILE" ]; then
  if [ "$(id -u)" -eq 0 ] && [ -w /run ]; then
    PIDFILE="/run/beast-webserver.pid"
  elif [ -n "${XDG_RUNTIME_DIR:-}" ] && [ -w "${XDG_RUNTIME_DIR}" ]; then
    PIDFILE="${XDG_RUNTIME_DIR}/beast-webserver.pid"
  else
    PIDFILE="/tmp/beast-webserver.pid"
  fi
fi

if [ -z "$LOGFILE" ]; then
  if [ "$(id -u)" -eq 0 ] && [ -w /var/log ]; then
    LOGFILE="/var/log/beast-webserver.log"
  else
    LOGFILE="/tmp/beast-webserver.log"
  fi
fi

is_beast_pid() {
  pid="$1"
  case "$pid" in
    ''|*[!0-9]*) return 1 ;;
  esac
  kill -0 "$pid" 2>/dev/null || return 1
  if [ -r "/proc/$pid/comm" ]; then
    comm="$(cat "/proc/$pid/comm" 2>/dev/null || true)"
    case "$comm" in
      beast-webserver*) return 0 ;;
      *) return 1 ;;
    esac
  fi
  return 0
}

read_running_pid() {
  if [ ! -f "$PIDFILE" ]; then
    return 1
  fi
  pid="$(cat "$PIDFILE" 2>/dev/null || true)"
  if is_beast_pid "$pid"; then
    printf '%s\n' "$pid"
    return 0
  fi
  return 1
}

do_status() {
  if pid="$(read_running_pid)"; then
    echo "beast-webserver is running (pid $pid)"
    return 0
  fi
  echo "beast-webserver is not running"
  return 3
}

do_start() {
  if pid="$(read_running_pid)"; then
    echo "beast-webserver is already running (pid $pid)"
    return 0
  fi
  rm -f "$PIDFILE"

  if [ ! -x "$BIN" ]; then
    echo "beast-webserver-ctl: executable not found: $BIN" >&2
    return 1
  fi
  if [ ! -r "$CONFIG" ]; then
    echo "beast-webserver-ctl: config file not readable: $CONFIG" >&2
    return 1
  fi

  mkdir -p "$(dirname "$PIDFILE")" "$(dirname "$LOGFILE")"

  nohup "$BIN" "$CONFIG" >>"$LOGFILE" 2>&1 </dev/null &
  pid="$!"
  printf '%s\n' "$pid" >"$PIDFILE"

  # Wait briefly to catch immediate config or bind failures.
  sleep 0.3
  if ! is_beast_pid "$pid"; then
    rm -f "$PIDFILE"
    echo "beast-webserver failed to start. Recent log ($LOGFILE):" >&2
    tail -n 20 "$LOGFILE" >&2 || true
    return 1
  fi

  echo "Started beast-webserver (pid $pid, config $CONFIG, log $LOGFILE)"
}

do_stop() {
  if ! pid="$(read_running_pid)"; then
    rm -f "$PIDFILE"
    echo "beast-webserver is not running"
    return 0
  fi

  kill -TERM "$pid" 2>/dev/null || true

  elapsed=0
  max_ticks=$((STOP_TIMEOUT * 5))
  while [ "$elapsed" -lt "$max_ticks" ]; do
    if ! is_beast_pid "$pid"; then
      rm -f "$PIDFILE"
      echo "Stopped beast-webserver (pid $pid)"
      return 0
    fi
    sleep 0.2
    elapsed=$((elapsed + 1))
  done

  echo "beast-webserver (pid $pid) did not stop within ${STOP_TIMEOUT}s; sending SIGKILL" >&2
  kill -KILL "$pid" 2>/dev/null || true
  sleep 0.2
  rm -f "$PIDFILE"
  echo "Killed beast-webserver (pid $pid)"
}

case "$ACTION" in
  start)   do_start ;;
  stop)    do_stop ;;
  restart) do_stop && do_start ;;
  status)  do_status ;;
esac
