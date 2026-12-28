#!/usr/bin/env bash
# Runs a command with a Linux Secret Service, so the keystore tests use a
# real one (CI's Linux test job and scripts/ci-local.sh call it):
#
#   scripts/with-secret-service.sh cargo test --workspace --all-features --locked
#
# It starts a private D-Bus session bus (dbus-run-session) and, on it, a
# throwaway GNOME Keyring whose login collection lives in a temporary
# directory, created and unlocked with a random password that is never
# stored. No display is passed on, so nothing can open a password prompt.
# Nothing touches the user's own keyring, and everything goes away when the
# command ends. SECRET_SERVICE_REQUIRED=1 is set, so a keystore test that
# cannot reach the service fails instead of skipping.
#
# Needs: dbus (dbus-run-session), gnome-keyring, libsecret-tools (secret-tool).
set -euo pipefail

if [ -z "${WITH_SECRET_SERVICE_INNER:-}" ]; then
  missing=""
  command -v dbus-run-session > /dev/null || missing="$missing dbus"
  command -v gnome-keyring-daemon > /dev/null || missing="$missing gnome-keyring"
  [ -x /usr/bin/secret-tool ] || [ -x /usr/local/bin/secret-tool ] || missing="$missing libsecret-tools"
  if [ -n "$missing" ]; then
    echo "with-secret-service: not installed:$missing" >&2
    exit 2
  fi
  export WITH_SECRET_SERVICE_INNER=1
  exec env -u DISPLAY -u WAYLAND_DISPLAY dbus-run-session -- bash "$0" "$@"
fi

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
mkdir -m 700 "$scratch/data" "$scratch/runtime"
export XDG_DATA_HOME="$scratch/data"
export XDG_RUNTIME_DIR="$scratch/runtime"

# The daemon prints NAME=VALUE lines (its control socket) for the caller.
export_lines() {
  local line
  while IFS= read -r line; do
    if [[ $line =~ ^[A-Z_][A-Z0-9_]*= ]]; then export "${line?}"; fi
  done
}
# A random password creates and unlocks the login collection. Each daemon
# call's output is captured first, so a failing daemon stops the wrapper
# (set -e) instead of running the command without a Secret Service.
password=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
unlocked=$(printf '%s' "$password" | gnome-keyring-daemon --unlock --components=secrets)
unset password
export_lines <<< "$unlocked"
started=$(gnome-keyring-daemon --start --components=secrets)
export_lines <<< "$started"
export SECRET_SERVICE_REQUIRED=1
"$@"
