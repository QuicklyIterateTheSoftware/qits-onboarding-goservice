#!/bin/sh
# qits onboarding: the one line.
#
#   curl -fsSL -H 'Qits-Key: <key>' {{BASE}} | sh
#   curl -fsSL -H 'Qits-Key: <key>' {{BASE}} | sudo env QITS_ONBOARDING_TOKEN='<token>' QITS_SYSTEM_RUNNER_...=... sh   # a node
#
# RENDERED by qits-onboarding (internal/public, qits-4239) with the platform's addresses; it carries
# no secret. It redeems a one-time onboarding token for a WireGuard tunnel to the platform's private
# network, and dispatches on the token's kind letter (qits_onb_<k>_...), with no network call:
#
#   t  a TARGET (a node): as root with systemd, download qits-node-tunnel, redeem with it, wait for
#      qits-system over the new tunnel, then run qits-system's own install script for the runner.
#   w, d, p  a WORKSTATION, DEVICE or PERSON on Linux (WSL too): download the qits CLI, check it
#      against its sha256, and run `qits onboarding`, which redeems the token and brings the
#      network-access companion up in Docker, exactly as `qits network-access up` does: the key is
#      made here and never leaves this machine, and the CLI keeps the tunnel current from then on.
#      Docker is required; the CLI checks it before the token is spent. Anything else uses the page,
#      {{BASE}}/, or the qits app.
#
# THE TOKEN: from QITS_ONBOARDING_TOKEN, else asked for on the terminal (/dev/tty, not echoed). It
# is passed on in the environment only: never in a command line (ps), never printed.
#
# THE KEY (qits-5197): a token is qits_onb_<k>_<key>~<secret>, and <key> is the download key the public
# host asks for. The script derives it from the token and sends it, as the Qits-Key header on curl's
# stdin (never in its command line), on every request to the public host: the node helper and the
# CLI with its latest.json. The programs it runs get it as QITS_ONBOARDING_KEY, for the redeem and
# their own downloads. A token of the old shape, qits_onb_<k>_<secret>, has no key and sends none.
# Every download comes before the redeem.
#
# Overrides: QITS_ONBOARDING_NAME (the device's name, default this host's short name),
# QITS_INSTALL_DIR (default ~/.local/bin), QITS_COMPANION_IMAGE (an override: a companion image
# already in Docker, as <image>:<version>, passed on as `--companion-image`; without it qits
# downloads the public one and loads it), QITS_NODE_TUNNEL_BIN
# (default /usr/local/bin/qits-node-tunnel).
#
# Everything is inside main(), called on the last line, so a download cut short runs nothing.
set -eu

BASE='{{BASE}}'
CLI_URL='{{CLI_URL}}'
SYSTEM_URL='{{SYSTEM_URL}}'
TARGETS_PAGE='{{TARGETS_PAGE}}'

# For every download, unquoted on purpose: give up when no connection is made in 15 s, or when
# nothing arrives for 30 s. No total limit, so a slow link still finishes.
DOWNLOAD_LIMITS='--connect-timeout 15 --speed-limit 1 --speed-time 30'

REFUSED="this onboarding token was refused (used, expired or revoked); ask for a fresh one"

die() {
  printf 'qits onboarding: %s\n' "$*" >&2
  exit 1
}

# read_token asks for the token on the terminal when the environment has none.
read_token() {
  if [ -n "${QITS_ONBOARDING_TOKEN:-}" ]; then
    return 0
  fi
  tty="${QITS_ONBOARDING_TTY:-/dev/tty}"
  # In a subshell: a failed redirection must end only that, never this script.
  if ! ( true <"$tty" >"$tty" ) 2>/dev/null; then
    die "no QITS_ONBOARDING_TOKEN and no terminal to ask for it on; run the line in a terminal, or open $BASE/"
  fi
  # Shown as typed: the token works once, and seeing a paste beats guessing at it.
  printf 'Onboarding token: ' >"$tty"
  token=''
  IFS= read -r token <"$tty" || true
  QITS_ONBOARDING_TOKEN="$token"
  unset token
  export QITS_ONBOARDING_TOKEN
}

# check_token refuses anything that is not of the token form, naming no part of it: 190 characters
# with the key, qits_onb_<k>_qk1.<...>~<secret>, or 54 of the old shape, qits_onb_<k>_<secret>.
check_token() {
  case "$QITS_ONBOARDING_TOKEN" in
    qits_onb_[pdwt]_*) ;;
    '') die "no token given; nothing was done." ;;
    *) die "that is not an onboarding token: one starts with qits_onb_ (paste the whole token)." ;;
  esac
  case "$QITS_ONBOARDING_TOKEN" in
    qits_onb_[pdwt]_qk1.*~*)
      case "$QITS_ONBOARDING_TOKEN" in
        *[!A-Za-z0-9_.~-]*) die "that is not an onboarding token: it carries a character no token has." ;;
      esac
      [ "${#QITS_ONBOARDING_TOKEN}" -eq 190 ] || die "that is not an onboarding token: one is 190 characters long."
      ;;
    *)
      case "$QITS_ONBOARDING_TOKEN" in
        *[!A-Za-z0-9_-]*) die "that is not an onboarding token: it carries a character no token has." ;;
      esac
      [ "${#QITS_ONBOARDING_TOKEN}" -eq 54 ] || die "that is not an onboarding token: one is 54 characters long."
      ;;
  esac
}

# derive_key sets KEY to the token's download key, everything between qits_onb_<k>_ and the ~, and
# exports it as QITS_ONBOARDING_KEY for the programs this script runs; none for an old-shape token.
derive_key() {
  KEY=''
  case "$QITS_ONBOARDING_TOKEN" in
    qits_onb_[pdwt]_qk1.*~*)
      KEY="${QITS_ONBOARDING_TOKEN#qits_onb_?_}"
      KEY="${KEY%%~*}"
      QITS_ONBOARDING_KEY="$KEY"
      export QITS_ONBOARDING_KEY
      ;;
  esac
}

# fetch is curl for the public host, with the download limits, sending the key as Qits-Key. The
# header goes on stdin, so the key is not in curl's command line.
fetch() {
  if [ -n "$KEY" ]; then
    printf 'Qits-Key: %s\n' "$KEY" | curl -fsSL $DOWNLOAD_LIMITS -H @- "$@"
  else
    curl -fsSL $DOWNLOAD_LIMITS "$@"
  fi
}

# host_name is this host's short name as a DNS label, or $1 when nothing is left of it.
host_name() {
  n="$(hostname -s 2>/dev/null || uname -n 2>/dev/null || true)"
  n="$(printf '%s' "${n%%.*}" | tr 'A-Z' 'a-z' | tr -c 'a-z0-9-' '-' | cut -c1-63 | sed 's/^-*//; s/-*$//')"
  if [ -n "$n" ]; then printf '%s' "$n"; else printf '%s' "$1"; fi
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | cut -d' ' -f1
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 -r "$1" | cut -d' ' -f1
  else
    die "no sha256sum, shasum or openssl to check the download with; install one and run again."
  fi
}

# ---- t: a node --------------------------------------------------------------------------------

node() {
  [ "$(id -u)" = 0 ] || die "a node's line runs as root; paste the whole line from $TARGETS_PAGE, with sudo."
  command -v systemctl >/dev/null 2>&1 || die "no systemd, so this host cannot run the node tunnel."

  bin="${QITS_NODE_TUNNEL_BIN:-/usr/local/bin/qits-node-tunnel}"
  echo "Downloading qits-node-tunnel..."
  if ! fetch "$BASE/qits-node-tunnel" -o "$bin.new"; then
    rm -f "$bin.new"
    die "could not download qits-node-tunnel from $BASE/qits-node-tunnel; try again in a minute."
  fi
  chmod 0755 "$bin.new" && mv -f "$bin.new" "$bin"

  name="${QITS_ONBOARDING_NAME:-$(host_name node)}"
  echo "Joining the private network as $name..."
  # The token goes in the environment (QITS_ONBOARDING_TOKEN), never on the command line, and so does
  # its key (QITS_ONBOARDING_KEY), which the redeem sends as Qits-Key.
  if ! "$bin" redeem --url "$BASE" --name "$name"; then
    die "the node could not redeem its token. If it was refused (used, expired or revoked), paste a fresh line from $TARGETS_PAGE."
  fi

  echo "Waiting for qits-system over the tunnel..."
  # The first request can start before the tunnel carries traffic and then never be answered, so each
  # one has its own limit, and the 60 s are real time, not only the sleeps (qits-4391).
  started="$(date +%s)"
  until curl -fsS --connect-timeout 5 --max-time 10 -o /dev/null "$SYSTEM_URL/q/health/ready" 2>/dev/null; do
    if [ "$(($(date +%s) - started))" -ge 60 ]; then
      die "the tunnel is up but $SYSTEM_URL does not answer after 60 s; check \`systemctl status qits-node-tunnel\`."
    fi
    sleep 2
  done

  if [ -z "${QITS_SYSTEM_RUNNER_REGISTRATION_TOKEN:-}" ]; then
    echo "This node is on the private network. The line named no runner (QITS_SYSTEM_RUNNER_*), so nothing more is installed."
    return 0
  fi
  echo "Installing the runner..."
  # qits-system's own install script, which reads the runner's values from this environment. The
  # registration token goes to curl on stdin, never on its command line.
  script="$(mktemp)"
  if ! printf 'Authorization: Bearer %s\n' "$QITS_SYSTEM_RUNNER_REGISTRATION_TOKEN" \
      | curl -fsSL $DOWNLOAD_LIMITS -H @- "$SYSTEM_URL/api/targets/install.sh" -o "$script"; then
    rm -f "$script"
    die "could not download the runner's install script from $SYSTEM_URL; paste a fresh line from $TARGETS_PAGE."
  fi
  status=0
  sh "$script" || status=$?
  rm -f "$script"
  [ "$status" -eq 0 ] || exit "$status"
}

# ---- w, d, p: a workstation -------------------------------------------------------------------

workstation() {
  kind="$1"
  os="$(uname -s 2>/dev/null || echo unknown)"
  case "$os" in
    Linux) ;;
    *) die "there is no qits CLI for $os yet; open $BASE/ in a browser, or use the qits app." ;;
  esac

  dir="${QITS_INSTALL_DIR:-$HOME/.local/bin}"
  mkdir -p "$dir" || die "could not make $dir; set QITS_INSTALL_DIR to a directory you may write."
  tmp="$(mktemp "$dir/.qits.XXXXXX")"
  trap 'rm -f "$tmp"' EXIT

  echo "Downloading the qits CLI..."
  want="$(fetch "$CLI_URL.json" | sed -n 's/.*"sha256"[[:space:]]*:[[:space:]]*"\([0-9A-Fa-f]\{64\}\)".*/\1/p' | head -n 1)" || true
  [ -n "$want" ] || die "could not read the qits CLI's sha256 from $CLI_URL.json; nothing was installed."
  fetch "$CLI_URL" -o "$tmp" || die "could not download the qits CLI from $CLI_URL; nothing was installed."
  got="$(sha256_of "$tmp" | tr 'A-F' 'a-f')"
  want="$(printf '%s' "$want" | tr 'A-F' 'a-f')"
  if [ "$got" != "$want" ]; then
    die "the downloaded qits CLI does not match its sha256 (got $got, want $want); nothing was installed."
  fi
  chmod +x "$tmp"
  "$tmp" --help >/dev/null 2>&1 || die "the downloaded qits CLI does not run on this system; nothing was installed. Open $BASE/ instead."
  mv -f "$tmp" "$dir/qits"
  trap - EXIT
  echo "Installed qits to $dir/qits."
  case ":${PATH}:" in
    *":${dir}:"*) ;;
    *)
      echo "$dir is not on PATH. Add it:"
      echo
      echo "  echo 'export PATH=\"\$PATH:$dir\"' >> ~/.bashrc"
      echo
      echo "Using zsh? Add the same line to ~/.zshrc instead. Then open a new shell."
      ;;
  esac

  name="${QITS_ONBOARDING_NAME:-$(host_name workstation)}"
  if ! command -v docker >/dev/null 2>&1; then
    echo "Docker is required: the network-access companion runs in it. Install and start Docker; qits checks it before the token is spent."
  fi
  echo "Joining the private network as $name..."
  # The token goes in the environment (QITS_ONBOARDING_TOKEN), never on the command line, its key
  # too (QITS_ONBOARDING_KEY: the redeem and the companion's download send it); the CLI finds the
  # redeem at this script's own base.
  QITS_ONBOARDING_PUBLIC_BASE="$BASE"
  export QITS_ONBOARDING_PUBLIC_BASE
  status=0
  if [ -n "${QITS_COMPANION_IMAGE:-}" ]; then
    "$dir/qits" onboarding --name "$name" --companion-image "$QITS_COMPANION_IMAGE" || status=$?
  else
    "$dir/qits" onboarding --name "$name" || status=$?
  fi
  case "$status" in
    0) ;;
    3) die "Docker is missing or not running (see above). Install or start Docker, then run this line again: the token was not used." ;;
    *) die "joining failed (see above). If $REFUSED." ;;
  esac

  echo
  echo "This machine is on the private network; \`qits network-access status\` keeps the tunnel current."
  echo "Next:"
  if [ "$kind" = p ]; then
    echo "  1. Register your account: open the registration link printed above in a browser."
    echo "  2. Sign in: qits login (the whole line, with --idp-url, is printed above)"
  else
    echo "  1. Sign in: qits login (the whole line, with --idp-url, is printed above)"
  fi
}

main() {
  read_token
  check_token
  derive_key
  rest="${QITS_ONBOARDING_TOKEN#qits_onb_}"
  kind="${rest%%_*}"
  unset rest
  case "$kind" in
    t) node ;;
    w | d | p) workstation "$kind" ;;
    *) die "that is not an onboarding token." ;;
  esac
}

main "$@"
