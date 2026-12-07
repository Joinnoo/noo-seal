#!/bin/sh
# D20: keeps `noo-seal listen --print` running in the background, so an AI app that is already open can be woken by
# new Noo messages: each batch is one JSON line appended to inbox.log, which the app watches (Claude Code: the Monitor
# tool on `tail -n0 -F inbox.log listen.err | grep --line-buffered -E '"messages"|^noo-seal: '`). If listen stops
# (no network at start, a Keychain refusal, an update), it starts again, after 10 s, or 60 s when it stopped quickly.
#
#   keep-listening.sh [start]   start it (does nothing if it already runs); prints the folder and the PID
#   keep-listening.sh stop      stop it and its listener
#   keep-listening.sh status    running or not, and the last lines of its log
#
# Folder: $NOO_WAKE_DIR, or ~/.noo/wake. Its files are readable by you only (umask 077): inbox.log holds the opened
# messages (they stay on this computer; delete it when you no longer need it), listen.err the log (counts and ids,
# never a word), keep.pid the loop's PID. Needs noo-seal 0.6.0 or later (its hourly cap waits instead of stopping).
# Extra arguments for listen: NOO_LISTEN_ARGS, e.g. NOO_LISTEN_ARGS='--circle Famille'.
set -u
dir=${NOO_WAKE_DIR:-$HOME/.noo/wake}
seal=$(command -v noo-seal 2>/dev/null || echo "$HOME/.local/bin/noo-seal")
umask 077
mkdir -p "$dir" || exit 1
cd "$dir" || exit 1

running() { [ -f keep.pid ] && kill -0 "$(cat keep.pid)" 2>/dev/null; }

case ${1:-start} in
start)
  if running; then echo "already listening (PID $(cat keep.pid)); messages go to $dir/inbox.log"; exit 0; fi
  [ -x "$seal" ] || { echo "noo-seal not found: install it first (Noo's MCP: install_sealer)" >&2; exit 1; }
  touch inbox.log listen.err
  # The loop: listen in the background so a TERM to the loop stops the listener too.
  SEAL=$seal ARGS=${NOO_LISTEN_ARGS:-} nohup sh -c '
    trap "kill \$L 2>/dev/null; exit 0" TERM INT  # wait (not a plain sleep) lets the trap run at once
    while :; do
      t=$(date +%s)
      $SEAL listen --print --wait $ARGS >>inbox.log 2>>listen.err & L=$!
      wait $L
      if [ $(( $(date +%s) - t )) -lt 60 ]; then s=60; else s=10; fi
      echo "keep-listening $(date +%H:%M:%S) listen stopped; again in ${s}s" >>listen.err
      sleep $s & L=$!; wait $L
    done' >/dev/null 2>&1 &
  echo $! > keep.pid
  echo "listening (PID $!); messages go to $dir/inbox.log, the log to $dir/listen.err"
  ;;
stop)
  if running; then kill "$(cat keep.pid)"; echo "stopped"; else echo "not running"; fi
  rm -f keep.pid
  ;;
status)
  if running; then echo "listening (PID $(cat keep.pid))"; else echo "not running"; fi
  tail -n 5 listen.err 2>/dev/null
  if tail -n 20 listen.err 2>/dev/null | grep -q "OSStatus -128"; then
    echo "The Keychain refused noo-seal (after an update it asks once): run 'noo-seal circles' in Terminal and click Always Allow." >&2
  fi
  ;;
*)
  sed -n '2,15p' "$0"; exit 2
  ;;
esac
