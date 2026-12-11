#!/usr/bin/env bash
# Restore forwarded SSH_* variables from a long-lived tmux server.
# Usage:
#   scripts/tmux-ssh.sh ssh host [args...]   # run a command with refreshed SSH_* env
#   source scripts/tmux-ssh.sh               # update SSH_* in the current bash/zsh shell

_syq_tmux_ssh_restore() {
  local env_out name val seen=" " nl
  nl="$(printf '\n.')"
  nl="${nl%.}"
  env_out="$(tmux show-env 2>/dev/null)" || return 0
  while IFS= read -r name; do
    case "$name" in
      -SSH_*) name="${name#-}" ;;
      SSH_*=*) name="${name%%=*}" ;;
      *) continue ;;
    esac
    case "$name" in
      ''|*[!A-Za-z0-9_]*) continue ;;
    esac
    case "$seen" in
      *" $name "*) continue ;;
    esac
    seen="${seen}${name} "
    if val="$(tmux show-env "$name" 2>/dev/null && printf .)"; then
      val="${val%.}"
      val="${val%"$nl"}"
      case "$val" in
        "-${name}") unset "$name" ;;
        "${name}="*) export "${name}=${val#"${name}="}" ;;
      esac
    fi
  done <<EOF
$env_out
EOF
}

_syq_tmux_ssh_restore
unset -f _syq_tmux_ssh_restore

_syq_tmux_ssh_sourced=0
if [ -n "${BASH_VERSION:-}" ]; then
  if [ "${BASH_SOURCE[0]}" != "$0" ]; then
    _syq_tmux_ssh_sourced=1
  fi
elif [ -n "${ZSH_VERSION:-}" ]; then
  case "${ZSH_EVAL_CONTEXT:-}" in
    *:file*) _syq_tmux_ssh_sourced=1 ;;
  esac
fi

if [ "$_syq_tmux_ssh_sourced" -eq 0 ]; then
  unset _syq_tmux_ssh_sourced
  if [ $# -eq 0 ]; then
    echo "Usage: scripts/tmux-ssh.sh <command> [args...]  (or: source scripts/tmux-ssh.sh)" >&2
    exit 2
  fi
  exec "$@"
fi
unset _syq_tmux_ssh_sourced
