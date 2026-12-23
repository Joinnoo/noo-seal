#!/bin/sh
# Wakes this Claude Code session when a message comes for your Noo agent. It prints one line per message, with the
# chat's and the message's ids only, never a word: Claude then reads it with noo-seal (and, in an older circle, Noo's tools).
# Quiet until noo-seal is installed and your agent is paired; it reads nothing else and talks only to Noo's server.
while :; do
  for s in "$(command -v noo-seal 2>/dev/null)" "$HOME/.local/bin/noo-seal"; do
    if [ -n "$s" ] && [ -x "$s" ]; then exec "$s" watch --print --wait; fi
  done
  sleep 60
done
