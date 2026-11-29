#!/usr/bin/env bash
# =============================================================================
#  infra_audit.sh  -  audit an EXISTING server (Docker / Kubernetes) over SSH
#
#  Run it from your Mac, Linux, WSL, or Windows Git Bash. Put your *.pem key in
#  the SAME FOLDER as this script. Nothing needs to be installed on the server.
#
#  What it does (one report file per requirement, saved in ./audit_reports/):
#   1  Logs in with the .pem (tries every *.pem and the usual default users)
#   2  01_instance_resources.txt    CPU / RAM / storage of the instance
#   3  02_images_pods_logs.txt      biggest images / pods / logs, in use?, safe to delete?
#   4  03_ports_licenses.txt        image port bindings + licence info
#   5  04_network_outbound.txt      network + outbound calls (incl. container traffic)
#   6  05_logins.txt                how many IPs logged in, and when
#   7  06_image_updates.txt         newer image? pull it, keep the previous version
#   8  07_connection_health.txt     packet loss, retransmits, repeated connections
#      00_summary.txt               findings ranked CRIT / WARN / INFO
#
#  SAFETY: steps 2-6 and 8 are read-only. Nothing is ever deleted.
#          Step 7 pulls newer images (old image is tagged "rollback-*" and kept).
#          Containers are only replaced if you pass --apply; the old container is
#          then kept (stopped) until a human removes it, with automatic rollback
#          if the new one does not become healthy.
#
#  Usage:   ./infra_audit.sh <host | user@host> [more hosts] [options]
#  Windows: use Git Bash (Git for Windows) or WSL. If you edited this file on
#           Windows and get odd errors, fix line endings:  sed -i 's/\r$//' infra_audit.sh
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TS="$(date +%Y%m%d_%H%M%S)"
OUT_ROOT="$SCRIPT_DIR/audit_reports"
SSH_PORT=22
SSH_USER=""
KEY_ARG=""
APPLY=0
FAIL_ON=""
LOCAL_MODE=0
HOSTS=()
KEY_COPIES=()
TMP_DIR=""
CUR_HOST=""; CUR_USER=""; CUR_KEY=""
DEFAULT_USERS="ec2-user ubuntu admin centos debian fedora bitnami root"
SSH_OPTS=(-o BatchMode=yes -o IdentitiesOnly=yes -o PreferredAuthentications=publickey
          -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10
          -o ServerAliveInterval=15 -o ServerAliveCountMax=6 -o LogLevel=ERROR)

log()  { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
warn() { printf '[%s] WARN: %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die()  { printf '[%s] ERROR: %s\n' "$(date +%H:%M:%S)" "$*" >&2; exit 1; }

usage() {
cat <<'USAGE_EOF'
infra_audit.sh - audit an existing server over SSH using the .pem key in this folder

USAGE
  ./infra_audit.sh <host | user@host> [more hosts...] [options]

OPTIONS
  -u, --user USER   SSH user. If omitted, tries: ec2-user ubuntu admin centos debian fedora bitnami root
  -k, --key FILE    Key to use. If omitted, every *.pem next to this script is tried
  -p, --port N      SSH port (default 22)
  -o, --out DIR     Report folder (default: ./audit_reports)
      --apply       Step 7: after pulling a newer image ALSO replace the running container
                    (old container + old image are kept; auto-rollback if unhealthy).
                    Without this flag, step 7 only pulls and preserves.
      --fail-on LVL Exit with code 3 if the summary has findings at LVL or above
                    (crit | warn). For CI pipelines. Reports are still saved.
      --local       Run the checks on THIS Linux machine instead of over SSH
  -h, --help        This help

ENV: AUDIT_HOST=<host> can be used instead of a positional host.
USAGE_EOF
}

cleanup() { [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ] && rm -rf "$TMP_DIR"; }

# --------------------------------------------------------------------------
#  SSH helpers
# --------------------------------------------------------------------------
rssh() { ssh "${SSH_OPTS[@]}" -i "$CUR_KEY" -p "$SSH_PORT" "${CUR_USER}@${CUR_HOST}" "$@"; }

# prints exactly one of:  OK | AUTH | FATAL:<message>
try_login() {   # $1=user $2=key $3=host
  local out attempt=1 errf="$TMP_DIR/ssh_err.txt" err
  while [ "$attempt" -le 3 ]; do
    : > "$errf"
    out="$(ssh "${SSH_OPTS[@]}" -i "$2" -p "$SSH_PORT" "$1@$3" 'echo AUDIT_OK' 2>"$errf" </dev/null)"
    if [ "$out" = "AUDIT_OK" ]; then echo OK; return 0; fi
    err="$(tr '\r\n' '  ' < "$errf")"
    case "$err" in
      *"HOST IDENTIFICATION HAS CHANGED"*|*"Host key verification failed"*)
        echo "FATAL:Host key for $3 changed or could not be verified. NOT overriding (possible MITM). Fix ~/.ssh/known_hosts yourself if the server was rebuilt."; return 0 ;;
      *"Permission denied"*|*"UNPROTECTED PRIVATE KEY"*|*"invalid format"*|*"Load key"*|*"no mutual signature"*|*"No supported authentication"*)
        echo AUTH; return 0 ;;
      *"timed out"*|*"refused"*|*"No route"*|*"Could not resolve"*|*"unreachable"*|*"reset by peer"*|*"closed by remote"*|*"banner exchange"*|*"Connection closed"*)
        if [ "$attempt" -ge 3 ]; then echo "FATAL:Cannot reach $3:$SSH_PORT after 3 tries (${err:-no detail}). Check IP, security group / firewall, and that the instance is running."; return 0; fi
        sleep $((attempt * 3)) ;;
      *) echo AUTH; return 0 ;;
    esac
    attempt=$((attempt + 1))
  done
  echo "FATAL:unexpected SSH failure for $3"
}

prepare_keys() {
  local k i=0 dst
  local cands=()
  if [ -n "$KEY_ARG" ]; then
    [ -f "$KEY_ARG" ] || die "Key file not found: $KEY_ARG"
    cands+=("$KEY_ARG")
  else
    shopt -s nullglob nocaseglob
    for k in "$SCRIPT_DIR"/*.pem; do [ -f "$k" ] && cands+=("$k"); done
    shopt -u nullglob nocaseglob
  fi
  [ "${#cands[@]}" -gt 0 ] || die "No .pem file found in $SCRIPT_DIR (put your key next to this script or use -k FILE)."
  for k in "${cands[@]}"; do
    if ! grep -q 'PRIVATE KEY' "$k" 2>/dev/null; then warn "Skipping '$k': does not look like a private key."; continue; fi
    grep -q 'ENCRYPTED' "$k" 2>/dev/null && warn "'$k' is passphrase-protected; BatchMode cannot prompt. Load it first with: ssh-add '$k'"
    i=$((i + 1)); dst="$TMP_DIR/key$i.pem"
    tr -d '\r' < "$k" > "$dst" || die "Cannot copy key $k"      # strips Windows CRLF
    chmod 600 "$dst" 2>/dev/null
    case "$(ls -ld "$dst" 2>/dev/null | cut -c1-10)" in
      "-rw-------") : ;;
      *) warn "Could not restrict key permissions on this filesystem; ssh may refuse the key. On Windows run from Git Bash or from WSL (not /mnt/c)." ;;
    esac
    KEY_COPIES+=("$dst")
  done
  [ "${#KEY_COPIES[@]}" -gt 0 ] || die "No usable private key found."
  log "Keys to try: ${#KEY_COPIES[@]}"
}

# --------------------------------------------------------------------------
#  Audit one host
# --------------------------------------------------------------------------
audit_host() {
  local target="$1" host user list u k res rdir ldir rc fetch_rc tar_rc applyflag pst
  user="$SSH_USER"
  case "$target" in
    *@*) user="${target%%@*}"; host="${target#*@}" ;;
    *)   host="$target" ;;
  esac
  [ -n "$host" ] || { warn "Empty host in '$target'"; return 1; }
  if [ -n "$user" ]; then list="$user"; else list="$DEFAULT_USERS"; fi

  CUR_HOST="$host"; CUR_USER=""; CUR_KEY=""
  log "================ $host ================"
  log "[login] trying key(s) x user(s) ..."
  for u in $list; do
    for k in "${KEY_COPIES[@]}"; do
      res="$(try_login "$u" "$k" "$host")"
      case "$res" in
        OK)      CUR_USER="$u"; CUR_KEY="$k"; break 2 ;;
        FATAL:*) warn "${res#FATAL:}"; return 1 ;;
        *)       : ;;
      esac
    done
  done
  if [ -z "$CUR_USER" ]; then
    warn "No working user/key combination for $host (tried users: $list). Use -u USER / -k KEY."
    warn "Last ssh error: $(tr '\r\n' '  ' < "$TMP_DIR/ssh_err.txt" 2>/dev/null | cut -c1-300)"
    case "$(cat "$TMP_DIR/ssh_err.txt" 2>/dev/null)" in
      *UNPROTECTED*|*"bad permissions"*) warn "The key file permissions are too open. On Windows run this from WSL (inside your Linux home, not /mnt/c) or Git Bash." ;;
    esac
    return 1
  fi
  log "[login] OK as '$CUR_USER'"

  rdir="/tmp/infra_audit_${TS}_$$"
  ldir="$OUT_ROOT/${host}_${TS}"
  mkdir -p "$ldir" || { warn "Cannot create $ldir"; return 1; }

  emit_remote_script > "$TMP_DIR/audit_remote.sh" || { warn "Cannot build remote payload"; return 1; }
  log "[upload] sending audit payload ..."
  if ! rssh "mkdir -p '$rdir/report' && cat > '$rdir/audit.sh' && chmod 700 '$rdir/audit.sh'" < "$TMP_DIR/audit_remote.sh"; then
    warn "Upload failed (is /tmp writable on the server?)"; return 1
  fi

  applyflag=""; [ "$APPLY" = 1 ] && applyflag="--apply"
  log "[run] executing on server (this can take a few minutes) ..."
  rssh "bash '$rdir/audit.sh' --out '$rdir/report' $applyflag" </dev/null 2>&1 | tee "$ldir/run.log"
  rc="${PIPESTATUS[0]}"
  [ "${rc:-1}" -ne 0 ] && warn "Remote audit exited with code $rc (partial results are still fetched)."

  log "[fetch] downloading reports ..."
  rssh "tar -C '$rdir/report' -cf - ." </dev/null | tar -xf - -C "$ldir"
  pst=("${PIPESTATUS[@]}"); fetch_rc="${pst[0]}"; tar_rc="${pst[1]}"
  if [ "$fetch_rc" -ne 0 ] || [ "$tar_rc" -ne 0 ] || [ ! -s "$ldir/00_summary.txt" ]; then
    warn "Fetch incomplete. Reports remain on the server in $rdir/report (copy with scp -i KEY -r)."
    return 1
  fi
  rssh "rm -rf '$rdir'" </dev/null || warn "Could not remove $rdir on the server (harmless; it is under /tmp)."

  log "DONE. Reports in: $ldir"
  echo
  sed -n '1,70p' "$ldir/00_summary.txt"
  if [ -n "$FAIL_ON" ]; then
    local pat='^\[CRIT\]'; [ "$FAIL_ON" = "warn" ] && pat='^\[(CRIT|WARN)\]'
    if grep -Eq "$pat" "$ldir/00_summary.txt"; then
      warn "$host: findings at '$FAIL_ON' level or above (--fail-on)."; return 3
    fi
  fi
  return 0
}

# --------------------------------------------------------------------------
#  main
# --------------------------------------------------------------------------
main() {
  while [ $# -gt 0 ]; do
    case "$1" in
      -H|--host)  [ $# -ge 2 ] || die "$1 needs a value"; HOSTS+=("$2"); shift 2 ;;
      -u|--user)  [ $# -ge 2 ] || die "$1 needs a value"; SSH_USER="$2"; shift 2 ;;
      -k|--key)   [ $# -ge 2 ] || die "$1 needs a value"; KEY_ARG="$2"; shift 2 ;;
      -p|--port)  [ $# -ge 2 ] || die "$1 needs a value"; SSH_PORT="$2"; shift 2 ;;
      -o|--out)   [ $# -ge 2 ] || die "$1 needs a value"; OUT_ROOT="$2"; shift 2 ;;
      --apply)    APPLY=1; shift ;;
      --fail-on)  [ $# -ge 2 ] || die "$1 needs a value"; FAIL_ON="$2"; shift 2
                  case "$FAIL_ON" in crit|warn) : ;; *) die "--fail-on must be 'crit' or 'warn'" ;; esac ;;
      --local)    LOCAL_MODE=1; shift ;;
      -h|--help)  usage; exit 0 ;;
      -*)         die "Unknown option: $1 (try --help)" ;;
      *)          HOSTS+=("$1"); shift ;;
    esac
  done
  case "$SSH_PORT" in ''|*[!0-9]*) die "Port must be a number" ;; esac
  mkdir -p "$OUT_ROOT" || die "Cannot create $OUT_ROOT"

  TMP_DIR="$(mktemp -d "${HOME:-/tmp}/.infra_audit.XXXXXX")" || die "Cannot create temp dir"
  trap cleanup EXIT
  trap 'exit 130' INT TERM

  if [ "$LOCAL_MODE" = 1 ]; then
    [ "$(uname -s)" = "Linux" ] || die "--local needs a Linux machine (the checks use /proc, ss, ip)."
    emit_remote_script > "$TMP_DIR/audit_remote.sh"
    local lo="$OUT_ROOT/local_${TS}" extra=""; [ "$APPLY" = 1 ] && extra="--apply"
    mkdir -p "$lo"
    bash "$TMP_DIR/audit_remote.sh" --out "$lo" $extra
    local lrc=$?
    echo; echo "Reports: $lo"; exit "$lrc"
  fi

  [ -z "${AUDIT_HOST:-}" ] || [ "${#HOSTS[@]}" -gt 0 ] || HOSTS+=("$AUDIT_HOST")
  [ "${#HOSTS[@]}" -gt 0 ] || { usage; die "No host given."; }
  command -v ssh >/dev/null 2>&1 || die "OpenSSH client not found. Windows: install Git for Windows (Git Bash) or use WSL. Mac/Linux: install openssh-client."
  command -v tar >/dev/null 2>&1 || die "tar not found."

  prepare_keys

  local h rc ok=0 bad=0 gated=0
  for h in "${HOSTS[@]}"; do
    audit_host "$h"; rc=$?
    case "$rc" in 0) ok=$((ok + 1)) ;; 3) gated=$((gated + 1)) ;; *) bad=$((bad + 1)) ;; esac
  done
  echo
  log "Finished: $ok clean, $gated with findings above --fail-on, $bad could not be audited."
  [ "$bad" -gt 0 ] && exit 1
  [ "$gated" -gt 0 ] && exit 3
  exit 0
}

# --------------------------------------------------------------------------
#  Payload executed ON the server (Linux, bash 4+). Uploaded over SSH.
# --------------------------------------------------------------------------
emit_remote_script() {
cat <<'__REMOTE_PAYLOAD__'
#!/usr/bin/env bash
# infra_audit remote payload. Read-only, except step 7 (docker pull; optional --apply).

if [ "$(uname -s)" != "Linux" ]; then echo "This payload needs Linux." >&2; exit 2; fi

# Re-run as root if passwordless sudo exists (needed for logs, docker root dir, auth logs)
if [ "$(id -u)" -ne 0 ] && [ -z "${AUDIT_ELEVATED:-}" ]; then
  if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    exec sudo -n env AUDIT_ELEVATED=1 bash "$0" "$@"
  fi
fi

OUT=""; APPLY=0
MIN_FREE_GB=3      # step 7: refuse to pull if less free space than this (GB)
BIG_LOG_MB=100     # flag logs bigger than this
HOT_CONN=10        # flag >= this many connections to/from one IP:port
BRUTE_FAILS=20     # flag >= this many failed-SSH log lines from one IP
CMD_TIMEOUT=60     # per-command timeout (seconds)

while [ $# -gt 0 ]; do
  case "$1" in
    --out)   [ $# -ge 2 ] || { echo "--out needs a value" >&2; exit 2; }; OUT="$2"; shift 2 ;;
    --apply) APPLY=1; shift ;;
    *)       echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -n "$OUT" ] || { echo "--out is required" >&2; exit 2; }
mkdir -p "$OUT" || { echo "cannot create $OUT" >&2; exit 2; }

TS="$(date +%Y%m%d%H%M%S)"
FLAGS="$OUT/.flags"; STATUS="$OUT/.status"; : > "$FLAGS"; : > "$STATUS"
export OUT TS CMD_TIMEOUT

# ------------------------------ helpers ------------------------------------
have() { command -v "$1" >/dev/null 2>&1; }
T()    { if have timeout; then timeout "$CMD_TIMEOUT" "$@"; else "$@"; fi; }
flag() { printf '%s\n' "$1" >> "$FLAGS"; }                  # "CRIT|WARN|INFO|message"
hdr()  { printf '\n==================== %s ====================\n' "$1"; }
hs()   { awk -v b="${1:-0}" 'BEGIN{split("B KB MB GB TB",u," ");i=1;while(b>=1024&&i<5){b/=1024;i++}printf "%.1f%s",b,u[i]}'; }

# L "label" "shell command"  -> runs it, always reports success / failure / timeout
L() {
  local label="$1" cmd="$2" rc
  printf '\n--- %s\n$ %s\n' "$label" "$cmd"
  if have timeout; then timeout "$CMD_TIMEOUT" bash -c "$cmd" 2>&1; rc=$?; else bash -c "$cmd" 2>&1; rc=$?; fi
  if [ "$rc" -eq 124 ]; then echo "[TIMED OUT after ${CMD_TIMEOUT}s]"
  elif [ "$rc" -ne 0 ]; then echo "[command exited with code $rc]"; fi
  return 0
}
# LI tool "label" "cmd" -> same, but states clearly when the tool is missing
LI() {
  local tool="$1"; shift
  if have "$tool"; then L "$@"; else printf '\n--- %s\n[SKIPPED: "%s" is not installed on this host]\n' "$1" "$tool"; fi
  return 0
}

# --------------------------- tool detection --------------------------------
detect_tools() {
  DOCKER_OK=0; DOCKER_NOTE="docker is not installed"
  if have docker; then
    if T docker info >/dev/null 2>"$OUT/.derr"; then DOCKER_OK=1; DOCKER_NOTE=""
    else DOCKER_NOTE="docker is installed but the daemon is not reachable: $(tr '\n' ' ' < "$OUT/.derr" | cut -c1-200)"; fi
  fi

  KC=""; KNOTE="no kubectl / k3s / microk8s with a reachable cluster found"
  local c cfg tried=" "
  for c in "kubectl" "k3s kubectl" "microk8s kubectl"; do
    [ -z "$KC" ] || break
    have "${c%% *}" || continue
    for cfg in "${KUBECONFIG:-}" "" /etc/kubernetes/admin.conf /etc/rancher/k3s/k3s.yaml \
               "${SUDO_USER:+/home/$SUDO_USER/.kube/config}" /root/.kube/config "${HOME:-/root}/.kube/config"; do
      case "$tried" in *" $c|$cfg "*) continue ;; esac
      tried="$tried$c|$cfg "
      if [ -n "$cfg" ]; then [ -r "$cfg" ] || continue; export KUBECONFIG="$cfg"; else unset KUBECONFIG; fi
      if T $c --request-timeout=5s get --raw=/version >/dev/null 2>&1; then
        KC="$c --request-timeout=20s"; KNOTE="using: $c${cfg:+ (KUBECONFIG=$cfg)}"; break
      fi
    done
  done
  [ -n "$KC" ] || unset KUBECONFIG

  CRI=""
  for c in "crictl" "k3s crictl"; do
    [ -z "$CRI" ] || break
    have "${c%% *}" || continue
    if T $c ps >/dev/null 2>&1; then CRI="$c"; fi
  done
  export DOCKER_OK KC CRI
}

# ======================= SECTION 2: instance resources =====================
sec_resources() {
  hdr "HOST IDENTITY"
  echo "Report time : $(date '+%F %T %Z')"
  echo "Hostname    : $(hostname 2>/dev/null)"
  if [ -r /etc/os-release ]; then ( . /etc/os-release; echo "OS          : ${PRETTY_NAME:-unknown}" ); fi
  echo "Kernel      : $(uname -r)"
  echo "Uptime      : $(uptime -p 2>/dev/null || uptime)"
  echo "Audited as  : $(id -un) (uid $(id -u))"
  if [ "$(id -u)" -ne 0 ]; then
    echo "NOTE        : not root and no passwordless sudo - some checks have limited visibility."
    flag "WARN|Audit ran without root: logs, docker files and auth logs may be only partly visible."
  fi

  hdr "CLOUD INSTANCE (AWS metadata, if present)"
  if have curl; then
    local tok v p
    tok="$(curl -s -m 2 -X PUT 'http://169.254.169.254/latest/api/token' -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' 2>/dev/null)"
    for p in instance-id instance-type placement/availability-zone local-ipv4 public-ipv4; do
      if [ -n "$tok" ]; then v="$(curl -s -m 2 -H "X-aws-ec2-metadata-token: $tok" "http://169.254.169.254/latest/meta-data/$p" 2>/dev/null)"
      else v="$(curl -s -m 2 "http://169.254.169.254/latest/meta-data/$p" 2>/dev/null)"; fi
      case "$v" in ""|*"<"*|*" "*) v="n/a (not AWS, or metadata blocked)" ;; esac
      printf '%-22s: %s\n' "$p" "$v"
    done
  else
    echo "[SKIPPED: curl not installed]"
  fi

  hdr "CPU"
  local cores l1 l5 l15 ratio
  cores="$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo)"; [ -n "$cores" ] || cores=1
  echo "vCPUs: $cores"
  LI lscpu "CPU model" "lscpu | grep -E 'Model name|Architecture|^CPU\(s\)|Thread|Core|Socket'"
  read -r l1 l5 l15 _ < /proc/loadavg
  ratio="$(awk -v l="$l5" -v c="$cores" 'BEGIN{printf "%.2f", l/c}')"
  echo; echo "Load average 1/5/15 min: $l1 / $l5 / $l15   (5-min load per vCPU: $ratio)"
  if awk -v r="$ratio" 'BEGIN{exit !(r>1.5)}'; then flag "CRIT|CPU overloaded: 5-min load is $ratio per vCPU."
  elif awk -v r="$ratio" 'BEGIN{exit !(r>1.0)}'; then flag "WARN|CPU busy: 5-min load is $ratio per vCPU."; fi
  LI top "CPU snapshot" "top -bn1 | head -15"
  LI vmstat "vmstat (3 samples)" "vmstat 1 3"
  L "Top 10 processes by CPU" "ps -eo pid,user,%cpu,%mem,rss,etime,comm --sort=-%cpu | head -11"

  hdr "RAM / SWAP"
  LI free "memory" "free -h"
  local mt ma pct
  mt="$(awk '/^MemTotal:/{print $2}' /proc/meminfo)"; ma="$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)"
  if [ -n "$mt" ] && [ -n "$ma" ] && [ "$mt" -gt 0 ]; then
    pct=$(( ma * 100 / mt ))
    echo; echo "Total RAM: $(hs $((mt*1024)))   Available: $(hs $((ma*1024))) (${pct}%)"
    [ "$pct" -lt 10 ] && flag "CRIT|RAM almost exhausted: only ${pct}% available."
    [ "$pct" -ge 10 ] && [ "$pct" -lt 20 ] && flag "WARN|RAM low: ${pct}% available."
  else
    echo "[could not read /proc/meminfo]"
  fi
  L "Top 10 processes by memory" "ps -eo pid,user,%mem,rss,etime,comm --sort=-%mem | head -11"

  hdr "STORAGE"
  L "Filesystems" "df -hT -x tmpfs -x devtmpfs -x squashfs -x overlay"
  L "Inodes" "df -ih -x tmpfs -x devtmpfs -x squashfs -x overlay"
  LI lsblk "Block devices" "lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT"
  local pu mp
  while read -r pu mp; do
    [ -n "$pu" ] || continue
    if [ "$pu" -ge 90 ]; then flag "CRIT|Disk $mp is ${pu}% full."
    elif [ "$pu" -ge 80 ]; then flag "WARN|Disk $mp is ${pu}% full."; fi
  done < <(df -P -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null | awk 'NR>1{gsub("%","",$5); print $5+0, $6}')
  while read -r pu mp; do
    [ -n "$pu" ] || continue
    [ "$pu" -ge 85 ] && flag "WARN|Inodes on $mp are ${pu}% used."
  done < <(df -iP -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null | awk 'NR>1{gsub("%","",$5); print $5+0, $6}')
  CMD_TIMEOUT=180 L "Biggest top-level directories (stay on one filesystem)" "du -xh --max-depth=1 / 2>/dev/null | sort -rh | head -15"
  CMD_TIMEOUT=180 L "Biggest directories under /var" "du -xh --max-depth=2 /var 2>/dev/null | sort -rh | head -15"
  return 0
}

# ============== SECTION 3: images / pods / logs: usage & deletability ======
docker_report() {
  hdr "DOCKER - DISK USAGE OVERVIEW"
  L "docker system df" "docker system df"

  hdr "DOCKER - LIVE CPU / MEMORY PER RUNNING CONTAINER (highest memory first)"
  if [ -z "$(T docker ps -q 2>/dev/null)" ]; then
    echo "(no running containers)"
  else
    echo "MEM% | CPU% | CONTAINER | MEM USAGE | NET I/O | BLOCK I/O"
    T docker stats --no-stream --format '{{.MemPerc}}|{{.CPUPerc}}|{{.Name}}|{{.MemUsage}}|{{.NetIO}}|{{.BlockIO}}' 2>&1 | sort -t'|' -k1,1nr
  fi
  L "Container writable-layer sizes" "docker ps -a -s --format 'table {{.Names}}\t{{.Status}}\t{{.Size}}'"

  hdr "DOCKER - IMAGES: size, who uses them, safe to delete?"
  declare -A TAGS SIZE RUN STOP
  local iid ref size cname state id drv path cfg
  while IFS='|' read -r iid cname state; do
    [ -n "$iid" ] || continue
    cname="${cname#/}"
    case "$state" in
      running|restarting|paused) RUN[$iid]+="${RUN[$iid]:+, }$cname($state)" ;;
      *)                         STOP[$iid]+="${STOP[$iid]:+, }$cname($state)" ;;
    esac
  done < <(T docker ps -aq --no-trunc 2>/dev/null | xargs -r docker inspect --format '{{.Image}}|{{.Name}}|{{.State.Status}}' 2>/dev/null)

  while IFS='|' read -r iid ref; do
    [ -n "$iid" ] || continue
    case "$ref" in *"<none>"*) ref="" ;; esac
    if [ -n "$ref" ]; then TAGS[$iid]+="${TAGS[$iid]:+, }$ref"
    elif [ -z "${TAGS[$iid]+x}" ]; then TAGS[$iid]=""; fi
  done < <(T docker image ls -a --no-trunc --format '{{.ID}}|{{.Repository}}:{{.Tag}}' 2>/dev/null)

  if [ "${#TAGS[@]}" -gt 0 ]; then
    while IFS='|' read -r iid size; do SIZE[$iid]="$size"; done \
      < <(printf '%s\n' "${!TAGS[@]}" | xargs -r docker image inspect --format '{{.Id}}|{{.Size}}' 2>/dev/null)
  fi

  local rows="$OUT/.img_rows" verdict tags run stop
  : > "$rows"
  for iid in "${!TAGS[@]}"; do
    tags="${TAGS[$iid]}"; size="${SIZE[$iid]:-0}"; run="${RUN[$iid]:-}"; stop="${STOP[$iid]:-}"
    if [ -n "$run" ]; then
      verdict="IN USE by running container(s): $run -> DO NOT DELETE"
    elif [ -n "$stop" ]; then
      verdict="CAUTION - used by STOPPED container(s): $stop -> remove those containers first, only if no longer needed"
    elif [ -z "$tags" ]; then
      verdict="SAFE - unused AND dangling (no tag, no container)"
    elif printf '%s' "$tags" | grep -q 'rollback-'; then
      verdict="KEEP - rollback copy created by this audit; delete only after a human confirms the new version works"
    else
      verdict="PROBABLY SAFE - no container uses it, but it is tagged: confirm it is not a version you may roll back to"
    fi
    printf '%s|%s|%s|%s\n' "$size" "${iid#sha256:}" "${tags:-<none>}" "$verdict" | sed 's/|\(.\{12\}\)[0-9a-f]*|/|\1|/' >> "$rows"
  done
  if [ -s "$rows" ]; then
    sort -t'|' -k1,1nr "$rows" | awk -F'|' 'function h(b,  i,u){split("B KB MB GB TB",u," ");i=1;while(b>=1024&&i<5){b/=1024;i++}return sprintf("%.1f%s",b,u[i])}
      {printf "%9s  %s  %s\n           => %s\n", h($1), $2, $3, $4}'
    local rec; rec="$(awk -F'|' '$4 ~ /^SAFE - unused AND dangling/ {s+=$1} END{printf "%d", s+0}' "$rows")"
    echo; echo "Reclaimable by deleting only the 'SAFE' dangling images: $(hs "$rec")  (layers shared with other images may make the real figure smaller)"
    echo "Command (review first):  docker image prune        # removes dangling images only"
    [ "$rec" -ge 1073741824 ] && flag "INFO|Docker: $(hs "$rec") of dangling images can be safely removed (docker image prune)."
  else
    echo "(no images found)"
  fi

  hdr "DOCKER - CONTAINER LOG FILES (largest first)"
  local lrows="$OUT/.log_rows" sz rot lverdict
  : > "$lrows"
  while IFS='|' read -r id cname state drv path cfg; do
    [ -n "$id" ] || continue
    cname="${cname#/}"; sz=-1
    if [ "$drv" = "local" ] && [ -z "$path" ]; then path="/var/lib/docker/containers/$id/local-logs/container.log"; fi
    case "$drv" in
      json-file|local)
        if [ -n "$path" ] && [ -r "$path" ]; then sz="$(stat -c %s "$path" 2>/dev/null || echo -1)"; fi ;;
    esac
    case "$cfg" in *max-size*) rot="yes" ;; *) rot="NO" ;; esac
    if [ "$drv" != "json-file" ] && [ "$drv" != "local" ]; then
      lverdict="driver '$drv': logs are NOT on local disk (see the logging backend)"
    elif [ "$sz" -lt 0 ]; then
      lverdict="UNKNOWN - log file unreadable (need root) or missing"
    else
      case "$state" in
        running|restarting|paused)
          lverdict="IN USE - active log of a running container: never rm the file; archive it, then 'truncate -s 0 <file>', and set max-size/max-file" ;;
        *) lverdict="SAFE once the stopped container is removed (docker rm deletes its log)" ;;
      esac
      if [ "$sz" -ge $((BIG_LOG_MB * 1048576)) ]; then
        flag "WARN|Container '$cname' log is $(hs "$sz") (rotation configured: $rot)."
      fi
    fi
    printf '%s|%s|%s|%s|%s|%s|%s\n' "$sz" "$cname" "$state" "$drv" "$rot" "$lverdict" "$path" >> "$lrows"
  done < <(T docker ps -aq --no-trunc 2>/dev/null | xargs -r docker inspect --format '{{.Id}}|{{.Name}}|{{.State.Status}}|{{.HostConfig.LogConfig.Type}}|{{.LogPath}}|{{.HostConfig.LogConfig.Config}}' 2>/dev/null)
  if [ -s "$lrows" ]; then
    sort -t'|' -k1,1nr "$lrows" | awk -F'|' 'function h(b,  i,u){if(b<0)return "n/a";split("B KB MB GB TB",u," ");i=1;while(b>=1024&&i<5){b/=1024;i++}return sprintf("%.1f%s",b,u[i])}
      {printf "%9s  %-28s state=%-10s driver=%-9s rotation=%s\n           => %s\n           file: %s\n", h($1),$2,$3,$4,$5,$6,$7}'
  else
    echo "(no containers)"
  fi
  [ -r /etc/docker/daemon.json ] && L "Docker daemon log settings" "grep -n -i 'log' /etc/docker/daemon.json || echo '(no log settings in daemon.json -> unlimited json-file logs by default)'"

  hdr "DOCKER - VOLUMES NOT ATTACHED TO ANY CONTAINER"
  local dv; dv="$(T docker volume ls -qf dangling=true 2>/dev/null)"
  if [ -n "$dv" ]; then
    echo "$dv" | sed 's/^/  /'
    echo "ADVICE: CAUTION - volumes can hold DATA (databases, uploads). Inspect before deleting: docker volume inspect <name>"
  else
    echo "(none)"
  fi
  L "Build cache" "docker system df | grep -i 'build cache'; echo 'ADVICE: build cache is SAFE to clear: docker builder prune'"
  return 0
}

k8s_report() {
  hdr "KUBERNETES - NODES AND PODS"
  L "nodes" "$KC get nodes -o wide"
  L "node usage (needs metrics-server)" "$KC top nodes"
  local pods="$OUT/.pods" top="$OUT/.top" uids="$OUT/.uids"
  $KC get pods -A --no-headers -o custom-columns='NS:.metadata.namespace,NAME:.metadata.name,PHASE:.status.phase,OWNER:.metadata.ownerReferences[0].kind,RESTARTS:.status.containerStatuses[*].restartCount,UID:.metadata.uid,IMAGES:.spec.containers[*].image' > "$pods" 2>"$OUT/.pods_err"
  if [ ! -s "$pods" ]; then echo "[could not list pods: $(tr '\n' ' ' < "$OUT/.pods_err" | cut -c1-200)]"; return 0; fi
  awk '{print $6}' "$pods" > "$uids"
  if ! $KC top pods -A --no-headers > "$top" 2>"$OUT/.top_err"; then
    : > "$top"; echo "NOTE: 'kubectl top' failed (metrics-server missing?): $(tr '\n' ' ' < "$OUT/.top_err" | cut -c1-160)"
    echo "      Pods are listed without CPU/MEM numbers."
  fi
  echo
  echo "PODS - highest memory first (verdict = may this pod be deleted?)"
  awk -v topf="$top" '
    function mi(s,  n,u){ n=s+0; u=s; gsub(/[0-9.]/,"",u); if(u=="Ki")return n/1024; if(u=="Mi")return n; if(u=="Gi")return n*1024; if(u=="Ti")return n*1048576; return n/1048576 }
    BEGIN{ while ((getline line < topf) > 0) { split(line,a," "); k=a[1] "/" a[2]; cpu[k]=a[3]; mem[k]=a[4] } }
    { k=$1 "/" $2; m=(k in mem)? mi(mem[k]) : -1; c=(k in cpu)? cpu[k] : "n/a"
      r=0; n=split($5,rs,","); for(i=1;i<=n;i++) r+=rs[i]
      if ($3=="Succeeded") v="SAFE - completed pod"
      else if ($3=="Failed") v="SAFE - failed/evicted pod (read its logs first)"
      else if ($3=="Running" || $3=="Pending") {
        if ($4=="<none>") v="IN USE - bare pod, NO controller: deleting it loses it for good -> NOT SAFE"
        else if ($4=="StatefulSet") v="IN USE - StatefulSet (stateful) -> NOT SAFE; scale/rollout instead"
        else if ($4=="Job") v="RUNNING job -> NOT SAFE until it finishes"
        else v="IN USE - managed by " $4 ": deleting only restarts it (brief disruption); to free resources scale/remove the owner"
      } else v="UNKNOWN phase - check kubectl describe"
      printf "%.0f|%s|%s|%s|%s|%s|%d|%s|%s\n", m, k, c, (m>=0? sprintf("%.0fMi",m):"n/a"), $3, $4, r, v, $7 }' "$pods" \
    | sort -t'|' -k1,1nr | head -40 \
    | awk -F'|' '{printf "%-50s cpu=%-8s mem=%-8s phase=%-9s owner=%-12s restarts=%s\n      => %s\n      images: %s\n", $2,$3,$4,$5,$6,$7,$8,$9}'

  hdr "KUBERNETES - POD LOGS ON THIS NODE (/var/log/pods, largest first)"
  if [ -d /var/log/pods ]; then
    du -sk /var/log/pods/*/ 2>/dev/null | sort -nr | head -20 | while read -r kb dir; do
      local base uid v
      base="$(basename "$dir")"; uid="${base##*_}"
      if grep -qx "$uid" "$uids"; then v="IN USE - pod still exists (rotation is done by kubelet: containerLogMaxSize / containerLogMaxFiles)"
      else v="SAFE - ORPHANED: the pod no longer exists in the cluster"; fi
      printf '%9s  %s\n           => %s\n' "$(hs $((kb*1024)))" "$base" "$v"
    done
  else
    echo "(no /var/log/pods on this host - not a kubelet node, or different log path)"
  fi
  return 0
}

cri_report() {
  hdr "CONTAINER RUNTIME (crictl) - IMAGES BY SIZE"
  local psout="$OUT/.cri_ps"; $CRI ps -a > "$psout" 2>&1
  $CRI images 2>/dev/null | awk 'NR>1{s=$4; n=s+0; if (s ~ /GB$/) n*=1024; else if (s ~ /[kK]B$/) n/=1024; else if (s ~ /MB$/) n=n; else n/=1048576; printf "%d|%s:%s|%s|%s\n", n, $1, $2, $3, $4}' \
    | sort -t'|' -k1,1nr | head -25 | while IFS='|' read -r _ name id sz; do
        if grep -qF "${id:0:12}" "$psout" || grep -qF "$name" "$psout"; then v="in use per 'crictl ps -a'"
        else v="no container references it (verify; 'crictl rmi --prune' removes only unused images)"; fi
        printf '%10s  %-60s %s\n           => %s\n' "$sz" "$name" "${id:0:12}" "$v"
      done
  return 0
}

host_logs_report() {
  hdr "HOST LOG FILES AND JOURNAL"
  LI journalctl "journald disk usage" "journalctl --disk-usage"
  echo; echo "Files over 20MB under /var/log (largest first):"
  local f s found=0
  while IFS='|' read -r s f; do
    [ -n "$f" ] || continue; found=1
    local v
    case "$f" in
      *.gz|*.xz|*.bz2|*.zst|*.old|*.[0-9]|*.[0-9][0-9]) v="SAFE - rotated/old copy (archive first if you need history)" ;;
      *) if have fuser && fuser -s "$f" 2>/dev/null; then v="IN USE - open by a running process: do not rm; use logrotate or 'truncate -s 0'"
         else v="CAUTION - active-looking log not currently open; check with 'lsof $f' before removing"; fi ;;
    esac
    printf '%9s  %s\n           => %s\n' "$(hs "$s")" "$f" "$v"
  done < <(find /var/log -xdev -type f -size +20M -printf '%s|%p\n' 2>/dev/null | sort -t'|' -k1,1nr | head -20)
  [ "$found" -eq 0 ] && echo "  (none)"
  return 0
}

sec_containers() {
  hdr "SCOPE & SAFETY"
  cat <<'EOF'
This script NEVER deletes anything. "SAFE to delete" is advice only.
Legend:  IN USE = referenced by a running container/pod -> do not delete
         CAUTION = referenced by a stopped container / controller-managed pod -> decide consciously
         SAFE    = referenced by nothing (dangling image, orphaned log, completed pod)
EOF
  echo
  echo "Docker      : $( [ "$DOCKER_OK" = 1 ] && echo available || echo "NOT available - $DOCKER_NOTE" )"
  echo "Kubernetes  : $( [ -n "$KC" ] && echo "available ($KNOTE)" || echo "NOT available - $KNOTE" )"
  echo "crictl      : $( [ -n "$CRI" ] && echo "available ($CRI)" || echo "not available" )"
  [ "$DOCKER_OK" = 1 ] && docker_report
  [ -n "$KC" ] && k8s_report
  [ -n "$CRI" ] && cri_report
  host_logs_report
  return 0
}

# ===================== SECTION 4: ports & licences =========================
license_of() {   # $1 = image id ; prints "<license>|<label key>"  or "|"
  local k v
  for k in org.opencontainers.image.licenses org.label-schema.license org.opencontainers.image.license license licenses; do
    v="$(docker image inspect --format "{{index .Config.Labels \"$k\"}}" "$1" 2>/dev/null)"
    if [ -n "$v" ] && [ "$v" != "<no value>" ]; then printf '%s|%s' "$v" "$k"; return 0; fi
  done
  printf '|'
}
registry_kind() {  # $1 = image ref
  local host="${1%%/*}"
  case "$1" in */*) : ;; *) echo "Docker Hub (public)"; return ;; esac
  case "$host" in
    *.*|*:*) : ;;
    *) echo "Docker Hub (public)"; return ;;
  esac
  case "$host" in
    docker.io|index.docker.io|registry-1.docker.io) echo "Docker Hub (public)" ;;
    ghcr.io|quay.io|public.ecr.aws|gcr.io|registry.k8s.io|k8s.gcr.io|mcr.microsoft.com) echo "public registry ($host)" ;;
    *) echo "PRIVATE registry ($host)" ;;
  esac
}

sec_ports() {
  hdr "HOST LISTENING SOCKETS (what is reachable on this machine)"
  if have ss; then L "TCP/UDP listeners with owning process" "ss -tulnp"
  else LI netstat "listeners" "netstat -tulnp"; fi

  if [ "$DOCKER_OK" = 1 ]; then
    hdr "DOCKER - PORT BINDINGS PER CONTAINER (actual bindings)"
    local iid cname state ports nm
    local pub=0
    T docker ps -aq --no-trunc 2>/dev/null | xargs -r docker inspect --format '{{.Image}}|{{.Name}}|{{.State.Status}}|{{.HostConfig.NetworkMode}}|{{range $p,$b := .NetworkSettings.Ports}}{{if $b}}{{range $b}}{{.HostIp}}:{{.HostPort}}->{{$p}} {{end}}{{else}}{{$p}}(not published) {{end}}{{end}}' 2>/dev/null > "$OUT/.cports"
    if [ -s "$OUT/.cports" ]; then
      while IFS='|' read -r iid cname state nm ports; do
        cname="${cname#/}"
        printf '%-28s state=%-9s net=%-10s ports: %s\n' "$cname" "$state" "$nm" "${ports:-none}"
        [ "$nm" = "host" ] && echo "      (host network: it listens directly on the host; see listeners above)"
        case "$ports" in
          *"0.0.0.0:"*|*":::"*|*"[::]:"*|*" :"[0-9]*) echo "      !! bound to ALL interfaces - reachable from outside if the security group / firewall allows it"; pub=$((pub+1)) ;;
        esac
      done < "$OUT/.cports"
      [ "$pub" -gt 0 ] && flag "INFO|$pub container(s) publish ports on all interfaces (0.0.0.0) - confirm the security group restricts them."
    else
      echo "(no containers)"
    fi

    hdr "DOCKER - IMAGES: exposed ports and LICENCE"
    echo "Licence data comes from image labels. If an image declares none, it is reported as NOT DECLARED - never guessed."
    local ids ref tags lic src exp vend source
    ids="$(T docker image ls --no-trunc --format '{{.ID}}' 2>/dev/null | sort -u)"
    if [ -z "$ids" ]; then echo "(no images)"; fi
    for iid in $ids; do
      tags="$(docker image ls --no-trunc --format '{{.ID}}|{{.Repository}}:{{.Tag}}' 2>/dev/null | awk -F'|' -v i="$iid" '$1==i && $2 !~ /<none>/ {printf "%s ", $2}')"
      [ -n "$tags" ] || tags="<dangling>"
      exp="$(docker image inspect --format '{{range $p,$_ := .Config.ExposedPorts}}{{$p}} {{end}}' "$iid" 2>/dev/null)"
      IFS='|' read -r lic src <<< "$(license_of "$iid")"
      vend="$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.vendor"}}' "$iid" 2>/dev/null)"
      source="$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.source"}}' "$iid" 2>/dev/null)"
      echo
      echo "IMAGE  : $tags (${iid:7:12})" | cut -c1-200
      echo "  Exposed ports (from image): ${exp:-none declared}"
      if [ -n "$lic" ]; then echo "  Licence: $lic   [label: $src]"
      else
        echo "  Licence: NOT DECLARED in image labels -> check the vendor/source page (vendor='${vend:-?}', source='${source:-?}')"
      fi
      for ref in $tags; do
        [ "$ref" = "<dangling>" ] && continue
        echo "  Registry: $ref -> $(registry_kind "$ref")"
        case "$(registry_kind "$ref")" in PRIVATE*) echo "  !! private registry: licence is internal/commercial - confirm terms with the image owner" ;; esac
        case "$ref" in *enterprise*|*-ee*|*:ee*|*commercial*|*licensed*|*-pro*) echo "  !! name suggests a commercial/enterprise edition - verify subscription or licence key is valid" ;; esac
      done
    done
    hdr "DOCKER - LICENCE-LIKE ENVIRONMENT VARIABLES (names only, values hidden)"
    local any=0
    while IFS='|' read -r cname vars; do
      [ -n "$vars" ] || continue; any=1; echo "  ${cname#/}: $vars"
    done < <(T docker ps -aq --no-trunc 2>/dev/null | xargs -r docker inspect --format '{{.Name}}|{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null | awk -F'|' '
        NF>=2 && $1 != "" { cur=$1; line=$2 } NF==1 { line=$1; }
        { n=split(line,kv,"="); name=kv[1]; if (toupper(name) ~ /LICEN[SC]E/) { if (cur in v) v[cur]=v[cur] " " name; else { v[cur]=name; ord[++c]=cur } } }
        END{ for(i=1;i<=c;i++) print ord[i] "|" v[ord[i]] }')
    [ "$any" -eq 0 ] && echo "  (none found)"
  else
    hdr "DOCKER"; echo "Not available - $DOCKER_NOTE"
  fi

  if [ -n "$KC" ]; then
    hdr "KUBERNETES - CONTAINER PORTS PER POD"
    L "pods: containerPort / hostPort / images" "$KC get pods -A -o custom-columns=NS:.metadata.namespace,POD:.metadata.name,CONTAINER_PORTS:.spec.containers[*].ports[*].containerPort,HOST_PORTS:.spec.containers[*].ports[*].hostPort,IMAGES:.spec.containers[*].image"
    hdr "KUBERNETES - SERVICES EXPOSED OUTSIDE THE CLUSTER"
    L "all services" "$KC get svc -A -o wide"
    local ext; ext="$($KC get svc -A --no-headers 2>/dev/null | awk '$3=="NodePort"||$3=="LoadBalancer"{n++} END{print n+0}')"
    echo; echo "NodePort/LoadBalancer services: $ext"
    [ "$ext" -gt 0 ] && flag "INFO|$ext Kubernetes service(s) are NodePort/LoadBalancer (reachable from outside the cluster) - see 03_ports_licenses.txt."
    L "ingresses" "$KC get ingress -A"
    echo
    echo "LICENCE for Kubernetes images: labels are only readable here for images present in local Docker."
    echo "For others use:  skopeo inspect docker://<image> | grep -i licen   (or check the vendor page)."
    L "unique images used by pods" "$KC get pods -A -o jsonpath='{range .items[*]}{range .spec.containers[*]}{.image}{\"\\n\"}{end}{end}' | sort -u"
  fi
  return 0
}

# ======================= SECTION 5: network / outbound =====================
sec_network() {
  hdr "INTERFACES, ROUTES, DNS"
  LI ip "addresses" "ip -br addr"
  LI ip "routes" "ip route"
  L "DNS resolvers" "grep -v '^#' /etc/resolv.conf"
  LI ss "socket summary" "ss -s"
  LI iptables "iptables OUTPUT rules (egress filtering)" "iptables -S OUTPUT"

  if ! have ss; then
    echo; echo "[SKIPPED: 'ss' not installed -> cannot analyse live connections]"
    flag "WARN|'ss' is not installed: connection analysis skipped."
    return 0
  fi
  ss -tlnp 2>/dev/null | awk '$1=="LISTEN"{n=split($4,a,":"); print a[n]}' | sort -u > "$OUT/.listen_ports"
  ip -o addr 2>/dev/null | awk '{split($4,a,"/"); print a[1]}' | sort -u > "$OUT/.local_ips"

  ss -tnp 2>/dev/null | awk -v lf="$OUT/.listen_ports" '
    function port(ep){ sub(/.*:/,"",ep); return ep }
    function ipof(ep){ sub(/:[0-9*]+$/,"",ep); gsub(/\[/,"",ep); gsub(/\]/,"",ep); sub(/^::ffff:/,"",ep); return ep }
    function priv(a){ if (a ~ /^10\./ || a ~ /^127\./ || a ~ /^192\.168\./ || a ~ /^169\.254\./ || a ~ /^172\.(1[6-9]|2[0-9]|3[01])\./ || a ~ /^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\./) return 1
                      if (a=="::1" || a ~ /^fe80/ || a ~ /^[fF][cCdD]/) return 1; return 0 }
    BEGIN{ while ((getline p < lf) > 0) L[p]=1 }
    $1=="ESTAB" {
      lp=port($4); pi=ipof($5); pp=port($5)
      proc="?"; if (match($6,/\(\("[^"]*"/)) proc=substr($6,RSTART+3,RLENGTH-4)
      dir=(lp in L) ? "IN" : "OUT"; scope=priv(pi) ? "PRIVATE" : "PUBLIC"
      if (pi ~ /^127\./ || pi=="::1") { dir="LOCAL"; scope="LOOPBACK" }
      printf "%s\t%s\t%s\t%s\t%s:%s\t%s\n", dir, scope, proc, $4, pi, pp, pi
    }' > "$OUT/.conns.tsv"

  hdr "OUTBOUND CALLS FROM THE HOST (established TCP; process -> remote)"
  echo "Direction is decided by whether the local port is one this host LISTENS on (IN) or not (OUT)."
  echo; echo "[PUBLIC internet destinations]  count  process -> remote ip:port"
  awk -F'\t' '$1=="OUT"&&$2=="PUBLIC"{print $3 " -> " $5}' "$OUT/.conns.tsv" | sort | uniq -c | sort -nr | head -40 | sed 's/^/  /'
  echo; echo "[PRIVATE / VPC / internal destinations]  count  process -> remote ip:port"
  awk -F'\t' '$1=="OUT"&&$2=="PRIVATE"{print $3 " -> " $5}' "$OUT/.conns.tsv" | sort | uniq -c | sort -nr | head -40 | sed 's/^/  /'
  local npub; npub="$(awk -F'\t' '$1=="OUT"&&$2=="PUBLIC"{print $6}' "$OUT/.conns.tsv" | sort -u | wc -l)"
  echo; echo "Distinct PUBLIC IPs this host is talking to right now: $npub"
  flag "INFO|Host currently has outbound connections to $npub distinct public IP(s) - see 04_network_outbound.txt."

  echo; echo "[Reverse DNS of the busiest public destinations]"
  awk -F'\t' '$1=="OUT"&&$2=="PUBLIC"{print $6}' "$OUT/.conns.tsv" | sort | uniq -c | sort -nr | head -15 | while read -r c ip; do
    name=""; if have getent; then if have timeout; then name="$(timeout 3 getent hosts "$ip" 2>/dev/null | awk '{print $2; exit}')"; else name="$(getent hosts "$ip" 2>/dev/null | awk '{print $2; exit}')"; fi; fi
    printf '  %5s  %-40s %s\n' "$c" "$ip" "${name:-no reverse DNS}"
  done

  echo; echo "[Inbound established connections - clients by IP]"
  awk -F'\t' '$1=="IN"{print $6}' "$OUT/.conns.tsv" | sort | uniq -c | sort -nr | head -20 | sed 's/^/  /'

  hdr "OUTBOUND CALLS INCLUDING CONTAINERS / NAT (connection tracking)"
  echo "Container traffic is NATed, so it does not appear in 'ss' above. conntrack shows it."
  local ct=""
  if [ -r /proc/net/nf_conntrack ]; then ct="/proc/net/nf_conntrack"
  elif have conntrack; then conntrack -L > "$OUT/.ct" 2>/dev/null && ct="$OUT/.ct"; fi
  if [ -n "$ct" ]; then
    awk -v lf="$OUT/.local_ips" '
      function priv(a){ if (a ~ /^10\./ || a ~ /^127\./ || a ~ /^192\.168\./ || a ~ /^169\.254\./ || a ~ /^172\.(1[6-9]|2[0-9]|3[01])\./ || a ~ /^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\./) return 1
                        if (a=="::1" || a ~ /^fe80/ || a ~ /^[fF][cCdD]/) return 1; return 0 }
      BEGIN{ while ((getline x < lf) > 0) LOC[x]=1 }
      { proto=""; dst=""; dport=""; un=0
        for (i=1;i<=NF;i++) { f=$i
          if (proto=="" && (f=="tcp"||f=="udp"||f=="icmp")) proto=f
          else if (substr(f,1,4)=="dst=" && dst=="") dst=substr(f,5)
          else if (substr(f,1,6)=="dport=" && dport=="") dport=substr(f,7)
          else if (f=="[UNREPLIED]") un=1 }
        if (proto=="" || dst=="") next
        if (priv(dst) || (dst in LOC)) next
        key=proto "/" dst ":" dport; n[key]++; if (un) u[key]++ }
      END{ for (k in n) printf "%d\t%d\t%s\n", n[k], u[k]+0, k }' "$ct" | sort -t$'\t' -k1,1nr > "$OUT/.ct_out"
    echo "  conns  unreplied  proto/destination:port"
    head -30 "$OUT/.ct_out" | awk -F'\t' '{printf "  %5d  %9d  %s\n",$1,$2,$3}'
    [ -s "$OUT/.ct_out" ] || echo "  (no tracked outbound public flows)"
    local un; un="$(awk -F'\t' '{s+=$2} END{print s+0}' "$OUT/.ct_out")"
    echo; echo "Tracked outbound flows that never received a reply (blocked egress or packet loss): $un"
    [ "$un" -ge 5 ] && flag "WARN|$un outbound flows got no reply (UNREPLIED in conntrack): blocked egress or packet loss - see 04_network_outbound.txt."
  else
    echo "  [conntrack data unavailable: /proc/net/nf_conntrack missing and 'conntrack' not installed]"
    echo "  Container-originated outbound traffic therefore cannot be listed from the host."
  fi
  L "connected UDP sockets (e.g. DNS, NTP)" "ss -unp | head -30"
  return 0
}

# ========================= SECTION 6: logins ===============================
ssh_events() {
  local files
  files="$(ls -1tr /var/log/auth.log* 2>/dev/null)"
  [ -n "$files" ] || files="$(ls -1tr /var/log/secure* 2>/dev/null)"
  if [ -n "$files" ]; then
    # shellcheck disable=SC2086
    zcat -f $files 2>/dev/null
  elif have journalctl; then
    journalctl --no-pager -o short-iso --since "30 days ago" -t sshd -t sshd-session 2>/dev/null
  fi
}
ssh_source() {
  if ls /var/log/auth.log* >/dev/null 2>&1; then echo "/var/log/auth.log* (rotated files included)"
  elif ls /var/log/secure* >/dev/null 2>&1; then echo "/var/log/secure* (rotated files included)"
  elif have journalctl; then echo "journald (last 30 days, sshd units)"
  else echo "NONE"; fi
}

sec_logins() {
  hdr "CURRENTLY LOGGED IN"
  LI who "active sessions" "who -u"
  local nact nip
  nact="$(who 2>/dev/null | wc -l)"
  nip="$(who 2>/dev/null | sed -n 's/.*(\(.*\)).*/\1/p' | grep -E '^[0-9a-fA-F:.]+$' | sort -u | wc -l)"
  echo; echo "Active sessions: $nact   |   distinct remote IPs among them: $nip"

  hdr "LOGIN HISTORY FROM wtmp (last -i)"
  if have last; then
    last -i -F -n 5000 2>/dev/null | awk '$2 ~ /^(pts|tty)/ && $3 ~ /^[0-9a-fA-F:.]+$/ && $3 != "0.0.0.0" {
        ip=$3; ts=$4 " " $5 " " $6 " " $7 " " $8; n[ip]++; if (!(ip in lastseen)) lastseen[ip]=ts; firstseen[ip]=ts }
      END{ for (ip in n) printf "%d\t%s\t%s\t%s\n", n[ip], ip, firstseen[ip], lastseen[ip] }' | sort -t$'\t' -k1,1nr > "$OUT/.wtmp_ips"
    if [ -s "$OUT/.wtmp_ips" ]; then
      echo "Distinct remote IPs in wtmp: $(wc -l < "$OUT/.wtmp_ips")"
      echo; echo "LOGINS  IP                      FIRST SEEN                  LAST SEEN"
      awk -F'\t' '{printf "%6d  %-22s  %-26s  %s\n",$1,$2,$3,$4}' "$OUT/.wtmp_ips" | head -40
    else
      echo "(no remote logins recorded in wtmp)"
    fi
    L "last 40 raw wtmp entries" "last -i -F -n 40"
  else
    echo "[SKIPPED: 'last' not installed]"
  fi

  hdr "SUCCESSFUL SSH LOGINS FROM AUTH LOGS"
  local src; src="$(ssh_source)"
  echo "Source: $src"
  if [ "$src" = "NONE" ]; then
    echo "[No auth log and no journalctl: cannot analyse SSH logins]"
    flag "WARN|No SSH auth log source available: login history incomplete."
  else
    ssh_events | awk '
      /Accepted / {
        if ($1 ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]/) { ts=$1; h=substr($1, index($1,"T")+1, 2) } else { ts=$1 " " $2 " " $3; split($3,t,":"); h=t[1] }
        meth=""; user=""; ip=""
        for (i=4;i<=NF;i++) {
          if ($i=="Accepted" && meth=="") meth=$(i+1)
          else if ($i=="for" && user=="") { user=$(i+1); if (user=="invalid" && $(i+2)=="user") user=$(i+3) }
          else if ($i=="from" && ip=="") ip=$(i+1)
        }
        if (ip=="") next
        n[ip]++; if (!(ip in first)) first[ip]=ts; last[ip]=ts
        if (index(" " us[ip] " ", " " user " ")==0) us[ip]=us[ip] " " user
        hr[h+0]++; tot++
        print ts "\t" user "\t" ip "\t" meth > evf
      }
      END{
        for (ip in n) printf "%d\t%s\t%s\t%s\t%s\n", n[ip], ip, first[ip], last[ip], us[ip] > sumf
        for (i=0;i<24;i++) printf "%02d\t%d\n", i, hr[i]+0 > hrf
        print tot+0 > totf
      }' evf="$OUT/.login_events" sumf="$OUT/.login_sum" hrf="$OUT/.login_hr" totf="$OUT/.login_tot"
    if [ -s "$OUT/.login_sum" ]; then
      local ntot nuniq
      ntot="$(cat "$OUT/.login_tot")"; nuniq="$(wc -l < "$OUT/.login_sum")"
      echo "Successful logins in the available history: $ntot from $nuniq distinct IP(s)"
      flag "INFO|SSH: $nuniq distinct IP(s) logged in successfully ($ntot logins) - see 05_logins.txt."
      echo; echo "LOGINS  IP                      FIRST SEEN                  LAST SEEN                   USERS"
      sort -t$'\t' -k1,1nr "$OUT/.login_sum" | awk -F'\t' '{printf "%6d  %-22s  %-26s  %-26s  %s\n",$1,$2,$3,$4,$5}' | head -50
      echo; echo "Most recent 40 successful logins (time, user, ip, method):"
      tail -40 "$OUT/.login_events" | awk -F'\t' '{printf "  %-26s %-14s %-22s %s\n",$1,$2,$3,$4}'
      echo; echo "Logins by hour of day (server local time):"
      awk -F'\t' '{ bar=""; for(i=0;i<$2 && i<60;i++) bar=bar "#"; printf "  %s:00  %5d  %s\n",$1,$2,bar }' "$OUT/.login_hr"
    else
      echo "No 'Accepted' SSH logins found in this source (could be: no logins, log rotated away, logs unreadable without root, or logins via SSM/console)."
    fi

    hdr "FAILED / SUSPICIOUS SSH ATTEMPTS (log lines per source IP)"
    ssh_events | awk '
      /Failed password|Invalid user|authentication failure|Connection closed by (invalid|authenticating) user|Disconnected from (invalid|authenticating) user|maximum authentication attempts|Unable to negotiate|kex_exchange_identification|Did not receive identification/ {
        ip="(none)"
        for (i=4;i<=NF;i++) { f=$i; if (substr(f,1,6)=="rhost=") f=substr(f,7)
          if (f ~ /^[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*$/) { ip=f; break } }
        n[ip]++ }
      END{ for (ip in n) printf "%d\t%s\n", n[ip], ip }' | sort -t$'\t' -k1,1nr > "$OUT/.fail_ips"
    if [ -s "$OUT/.fail_ips" ]; then
      echo "LINES  SOURCE IP"
      head -20 "$OUT/.fail_ips" | awk -F'\t' '{printf "%6d  %s\n",$1,$2}'
      local c ip nb=0
      while IFS=$'\t' read -r c ip; do
        [ "$ip" = "(none)" ] && continue
        if [ "$c" -ge "$BRUTE_FAILS" ]; then nb=$((nb+1)); fi
      done < "$OUT/.fail_ips"
      [ "$nb" -gt 0 ] && flag "WARN|SSH: $nb IP(s) have >= $BRUTE_FAILS failed-login log lines (possible brute force) - see 05_logins.txt."
    else
      echo "(none found)"
    fi
  fi
  LI lastb "last failed logins (lastb)" "lastb -i -n 20"
  echo; echo "NOTE: logins through AWS SSM Session Manager or the serial console have no source IP and are not counted above."
  return 0
}

# ======================= SECTION 8: connection health ======================
tcp_probe() {   # host port count
  local h="$1" p="$2" n="$3" ok=0 fail=0 s e tot=0
  have timeout || { echo "  $h:$p  [SKIPPED: 'timeout' not installed]"; return 0; }
  for _ in $(seq 1 "$n"); do
    s="$(date +%s%N)"
    if timeout 3 bash -c "exec 3<>/dev/tcp/$h/$p" 2>/dev/null; then ok=$((ok+1)); e="$(date +%s%N)"; tot=$((tot + (e - s) / 1000000)); else fail=$((fail+1)); fi
    sleep 0.2
  done
  printf '  %-28s ok=%d fail=%d avg_connect=%s\n' "$h:$p" "$ok" "$fail" "$([ "$ok" -gt 0 ] && echo "$((tot/ok))ms" || echo n/a)"
  [ "$fail" -gt 0 ] && flag "WARN|TCP connect to $h:$p failed $fail/$n times (loss, filtering, or outage)."
  return 0
}
tcp_counters() { awk '/^Tcp:/{ if (!h) { for(i=2;i<=NF;i++) name[i]=$i; h=1 } else { for(i=2;i<=NF;i++) v[name[i]]=$i } } END{ print v["OutSegs"]+0, v["RetransSegs"]+0, v["InErrs"]+0, v["AttemptFails"]+0, v["EstabResets"]+0 }' /proc/net/snmp; }

sec_health() {
  hdr "PACKET LOSS / LATENCY (ICMP)"
  local gw dns t out loss
  gw="$(ip route 2>/dev/null | awk '/^default/{print $3; exit}')"
  dns="$(awk '/^nameserver/{print $2; exit}' /etc/resolv.conf 2>/dev/null)"
  if have ping; then
    for t in "$gw" "$dns" 1.1.1.1 8.8.8.8; do
      [ -n "$t" ] || continue
      case "$t" in 127.*) echo "  $t (local stub resolver) skipped"; continue ;; esac
      out="$(ping -c 15 -i 0.3 -W 2 -q "$t" 2>&1)"
      loss="$(printf '%s\n' "$out" | sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p')"
      echo "  $t  -> loss=${loss:-unknown}%   $(printf '%s\n' "$out" | grep -E 'rtt|round-trip' | sed 's/.*= //')"
      if [ -z "$loss" ]; then echo "     [ping output not understood: $(printf '%s' "$out" | head -c 120)]"
      elif awk -v l="$loss" 'BEGIN{exit !(l>=100)}'; then echo "     (100% loss: ICMP may simply be blocked - see the TCP probes below)"
      elif awk -v l="$loss" 'BEGIN{exit !(l>0)}'; then flag "WARN|Packet loss ${loss}% to $t - see 07_connection_health.txt."; fi
    done
  else
    echo "[SKIPPED: ping not installed]"
  fi

  hdr "TCP CONNECT TESTS AND DNS (real reachability)"
  tcp_probe 1.1.1.1 443 10
  tcp_probe 8.8.8.8 443 10
  tcp_probe registry-1.docker.io 443 5
  local ok=0
  for _ in 1 2 3 4 5; do getent hosts registry-1.docker.io >/dev/null 2>&1 && ok=$((ok+1)); done
  echo "  DNS lookups of registry-1.docker.io: $ok/5 succeeded"
  [ "$ok" -lt 5 ] && flag "WARN|DNS resolution failed $((5-ok))/5 times."

  hdr "INTERFACE ERRORS / DROPS (since boot)"
  awk '{ sub(":"," ") } NR>2 && $1 != "lo" { rp=$3; re=$4; rd=$5; tp=$11; te=$12; td=$13
         flagit=(re+te>0 || (rp>1000 && rd*1000>rp)) ? "  <-- CHECK" : ""
         printf "  %-16s rx_pkts=%s rx_err=%s rx_drop=%s | tx_pkts=%s tx_err=%s tx_drop=%s%s\n", $1,rp,re,rd,tp,te,td,flagit }' /proc/net/dev
  local bad; bad="$(awk '{ sub(":"," ") } NR>2 && $1!="lo" && $1 !~ /^(veth|docker|br-|cali|flannel|cni|lxc)/ { if ($4+$12>0 || ($3>1000 && $5*1000>$3)) n++ } END{print n+0}' /proc/net/dev)"
  [ "$bad" -gt 0 ] && flag "WARN|$bad physical/primary interface(s) show errors or >0.1% drops - see 07_connection_health.txt."

  hdr "TCP RETRANSMISSIONS"
  local o1 r1 e1 a1 s1 o2 r2 a2 s2 pct dpct
  read -r o1 r1 e1 a1 s1 <<< "$(tcp_counters)"
  echo "Since boot : segments_out=$o1 retransmitted=$r1 in_errors=$e1 failed_connect_attempts=$a1 established_resets=$s1"
  if [ "$o1" -gt 0 ]; then
    pct="$(awk -v r="$r1" -v o="$o1" 'BEGIN{printf "%.2f", r*100/o}')"
    echo "Retransmit ratio since boot: ${pct}%"
    awk -v p="$pct" 'BEGIN{exit !(p>3)}' && flag "WARN|TCP retransmit ratio since boot is ${pct}% (>3% suggests loss/congestion)."
  fi
  echo "Sampling 10 seconds of live traffic ..."
  sleep 10
  read -r o2 r2 _ a2 s2 <<< "$(tcp_counters)"
  echo "Last 10s   : segments_out=$((o2-o1)) retransmitted=$((r2-r1)) failed_connect_attempts=$((a2-a1)) resets=$((s2-s1))"
  if [ $((o2-o1)) -gt 50 ]; then
    dpct="$(awk -v r=$((r2-r1)) -v o=$((o2-o1)) 'BEGIN{printf "%.2f", r*100/o}')"
    echo "Live retransmit ratio: ${dpct}%"
    awk -v p="$dpct" 'BEGIN{exit !(p>5)}' && flag "CRIT|Live TCP retransmit ratio ${dpct}% over the last 10s: active packet loss."
  else
    echo "(too little traffic in the sample window to judge a live ratio)"
  fi
  [ $((a2-a1)) -gt 5 ] && flag "WARN|$((a2-a1)) failed outbound TCP connection attempts in 10s."

  hdr "SOCKET STATES (stuck / repeated connections)"
  if have ss; then
    ss -tan 2>/dev/null | awk 'NR>1{c[$1]++} END{for(s in c) printf "  %-12s %d\n", s, c[s]}' | sort
    local synsent closewait timewait synrecv
    synsent="$(ss -tan 2>/dev/null | awk '$1=="SYN-SENT"{n++} END{print n+0}')"
    closewait="$(ss -tan 2>/dev/null | awk '$1=="CLOSE-WAIT"{n++} END{print n+0}')"
    timewait="$(ss -tan 2>/dev/null | awk '$1=="TIME-WAIT"{n++} END{print n+0}')"
    synrecv="$(ss -tan 2>/dev/null | awk '$1=="SYN-RECV"{n++} END{print n+0}')"
    [ "$synsent" -gt 5 ]    && flag "WARN|$synsent connections stuck in SYN-SENT: outbound connect attempts are not being answered."
    [ "$closewait" -gt 50 ] && flag "WARN|$closewait connections in CLOSE-WAIT: an application is not closing sockets (leak)."
    [ "$timewait" -gt 20000 ] && flag "WARN|$timewait sockets in TIME-WAIT (very high connection churn)."
    [ "$synrecv" -gt 50 ]   && flag "WARN|$synrecv connections in SYN-RECV: possible SYN flood or overloaded listener."
    echo; echo "Thresholds used: SYN-SENT>5, CLOSE-WAIT>50, TIME-WAIT>20000, SYN-RECV>50"
  else
    echo "[SKIPPED: ss not installed]"
  fi

  hdr "REPEATED CONNECTIONS (>= $HOT_CONN to/from the same IP:port)"
  if [ -s "$OUT/.conns.tsv" ]; then
    echo "[OUTBOUND - same remote ip:port opened many times]"
    awk -F'\t' '$1=="OUT"{print $5}' "$OUT/.conns.tsv" | sort | uniq -c | sort -nr | awk -v t="$HOT_CONN" '$1>=t{printf "  %5d x  %s\n",$1,$2}' | head -20 | tee "$OUT/.hot_out"
    [ -s "$OUT/.hot_out" ] || echo "  (none)"
    [ -s "$OUT/.hot_out" ] && flag "INFO|Repeated outbound connections to the same endpoint (>= $HOT_CONN) - see 07_connection_health.txt (could be a connection pool or a reconnect loop)."
    echo; echo "[INBOUND - same client IP connected many times]"
    awk -F'\t' '$1=="IN"{print $6}' "$OUT/.conns.tsv" | sort | uniq -c | sort -nr | awk -v t="$HOT_CONN" '$1>=t{printf "  %5d x  %s\n",$1,$2}' | head -20 | tee "$OUT/.hot_in"
    [ -s "$OUT/.hot_in" ] || echo "  (none)"
    [ -s "$OUT/.hot_in" ] && flag "WARN|One or more client IPs hold >= $HOT_CONN simultaneous connections to this host - see 07_connection_health.txt."
  else
    echo "(no connection data collected - 'ss' missing or no established connections)"
  fi
  echo; echo "Repeated SSH login attempts per IP are listed in 05_logins.txt."

  hdr "CONNECTION TRACKING TABLE / KERNEL NETWORK ERRORS"
  if [ -r /proc/sys/net/netfilter/nf_conntrack_count ] && [ -r /proc/sys/net/netfilter/nf_conntrack_max ]; then
    local cc cm cp
    cc="$(cat /proc/sys/net/netfilter/nf_conntrack_count)"; cm="$(cat /proc/sys/net/netfilter/nf_conntrack_max)"
    cp=$(( cc * 100 / (cm > 0 ? cm : 1) ))
    echo "conntrack entries: $cc / $cm (${cp}%)"
    [ "$cp" -ge 80 ] && flag "CRIT|conntrack table is ${cp}% full: new connections will be DROPPED when it reaches 100%."
  else
    echo "conntrack counters not available."
  fi
  if have dmesg; then
    echo; echo "Recent kernel network messages:"
    local dm; dm="$(dmesg -T 2>&1 | grep -iE 'conntrack: table full|dropping packet|link is down|NIC Link|tx timeout|reset adapter|Out of memory|SYN flooding' | tail -20)"
    if [ -n "$dm" ]; then echo "$dm" | sed 's/^/  /'; flag "WARN|Kernel log contains network-related warnings - see 07_connection_health.txt."
    else echo "  (none; or dmesg is restricted for this user)"; fi
  fi

  hdr "RESTART LOOPS (repeated disconnect/reconnect of workloads)"
  if [ "$DOCKER_OK" = 1 ]; then
    echo "[Docker] container | restarts | status | exit code | OOM killed"
    T docker ps -aq --no-trunc 2>/dev/null | xargs -r docker inspect --format '{{.Name}}|{{.RestartCount}}|{{.State.Status}}|{{.State.ExitCode}}|{{.State.OOMKilled}}' 2>/dev/null \
      | awk -F'|' '{ n=$1; sub(/^\//,"",n); w=""; if ($2+0>=3) w="  <-- RESTARTING REPEATEDLY"; if ($5=="true") w=w "  <-- KILLED BY OOM"; printf "  %-30s restarts=%-4s %-10s exit=%-4s oom=%s%s\n", n,$2,$3,$4,$5,w }' | tee "$OUT/.restarts"
    grep -q 'RESTARTING' "$OUT/.restarts" && flag "WARN|Docker container(s) restarting repeatedly (RestartCount >= 3) - see 07_connection_health.txt."
    grep -q 'OOM' "$OUT/.restarts" && flag "CRIT|Docker container(s) were killed by the OOM killer - raise memory limit or fix the leak."
  else
    echo "[Docker not available]"
  fi
  if [ -n "$KC" ] && [ -s "$OUT/.pods" ]; then
    echo; echo "[Kubernetes] pods with restarts >= 3 or not healthy:"
    awk '{ r=0; n=split($5,a,","); for(i=1;i<=n;i++) r+=a[i]; if (r>=3 || ($3!="Running" && $3!="Succeeded")) printf "  %s/%s  phase=%s restarts=%d owner=%s\n",$1,$2,$3,r,$4 }' "$OUT/.pods" | head -30 | tee "$OUT/.krestarts"
    [ -s "$OUT/.krestarts" ] || echo "  (none)"
    [ -s "$OUT/.krestarts" ] && flag "WARN|Kubernetes pods with >=3 restarts or unhealthy phase - see 07_connection_health.txt."
  fi
  return 0
}

# ======================= SECTION 7: image updates ==========================
image_repo() {   # strip the tag from an image reference (registry:port safe)
  local last="${1##*/}"
  case "$last" in *:*) printf '%s' "${1%:*}" ;; *) printf '%s' "$1" ;; esac
}

write_reconstruct_py() {
cat > "$OUT/.reconstruct.py" <<'PYEOF'
import json, shlex, sys

def q(lst):
    return " ".join(shlex.quote(str(x)) for x in lst)

def main():
    cpath, ipath, outp = sys.argv[1:4]
    c = json.load(open(cpath))[0]
    img = json.load(open(ipath))[0]
    cfg = c.get("Config") or {}
    hc = c.get("HostConfig") or {}
    icfg = img.get("Config") or {}
    ns = c.get("NetworkSettings") or {}
    bad, a, cmd = [], [], []

    img_env = set(icfg.get("Env") or [])
    for e in cfg.get("Env") or []:
        if e not in img_env:
            a += ["-e", e]

    ep, iep = cfg.get("Entrypoint") or [], icfg.get("Entrypoint") or []
    cm, icm = cfg.get("Cmd") or [], icfg.get("Cmd") or []
    if ep != iep:
        a += ["--entrypoint", ep[0] if ep else ""]
        cmd = list(ep[1:]) + list(cm)
    elif cm != icm:
        cmd = list(cm)

    if cfg.get("User") and cfg.get("User") != icfg.get("User"):
        a += ["-u", cfg["User"]]
    if cfg.get("WorkingDir") and cfg.get("WorkingDir") != icfg.get("WorkingDir"):
        a += ["-w", cfg["WorkingDir"]]
    nm = hc.get("NetworkMode") or "default"
    hn = cfg.get("Hostname") or ""
    if hn and not c["Id"].startswith(hn) and nm != "host":
        a += ["--hostname", hn]
    if cfg.get("Tty"):
        a.append("-t")
    if cfg.get("OpenStdin"):
        a.append("-i")
    ilab = icfg.get("Labels") or {}
    for k, v in (cfg.get("Labels") or {}).items():
        if ilab.get(k) != v:
            a += ["--label", "%s=%s" % (k, v)]
    if (cfg.get("Healthcheck") or None) != (icfg.get("Healthcheck") or None):
        bad.append("custom healthcheck")

    handled = {"Binds", "PortBindings", "RestartPolicy", "NetworkMode", "Privileged", "CapAdd", "CapDrop",
               "Memory", "NanoCpus", "ExtraHosts", "Dns", "ReadonlyRootfs", "LogConfig", "ShmSize",
               "VolumesFrom", "Mounts", "Init"}
    ignore = {"MaskedPaths", "ReadonlyPaths", "ConsoleSize", "CgroupnsMode", "Runtime", "IpcMode", "Cgroup",
              "OomScoreAdj", "ContainerIDFile", "MemorySwappiness", "Annotations"}
    for k, v in hc.items():
        if k in handled or k in ignore:
            continue
        if v in (None, "", [], {}, 0, False):
            continue
        bad.append("HostConfig." + k)

    if hc.get("Privileged"): a.append("--privileged")
    for x in hc.get("CapAdd") or []: a += ["--cap-add", x]
    for x in hc.get("CapDrop") or []: a += ["--cap-drop", x]
    if hc.get("Memory"): a += ["--memory", str(hc["Memory"])]
    if hc.get("NanoCpus"): a += ["--cpus", str(hc["NanoCpus"] / 1e9)]
    for x in hc.get("ExtraHosts") or []: a += ["--add-host", x]
    for x in hc.get("Dns") or []: a += ["--dns", x]
    if hc.get("ReadonlyRootfs"): a.append("--read-only")
    if hc.get("Init"): a.append("--init")
    shm = hc.get("ShmSize")
    if shm and shm != 67108864: a += ["--shm-size", str(shm)]

    rp = hc.get("RestartPolicy") or {}
    if rp.get("Name") and rp["Name"] != "no":
        spec = rp["Name"]
        if rp.get("MaximumRetryCount"):
            spec += ":%d" % rp["MaximumRetryCount"]
        a += ["--restart", spec]

    lc = hc.get("LogConfig") or {}
    if lc.get("Type"):
        a += ["--log-driver", lc["Type"]]
        for k, v in (lc.get("Config") or {}).items():
            a += ["--log-opt", "%s=%s" % (k, v)]

    for cport, binds in (hc.get("PortBindings") or {}).items():
        for b in binds or []:
            hip, hp = b.get("HostIp") or "", b.get("HostPort") or ""
            if ":" in hip: hip = "[%s]" % hip
            if hip: spec = "%s:%s:%s" % (hip, hp, cport)
            elif hp: spec = "%s:%s" % (hp, cport)
            else: spec = cport
            a += ["-p", spec]

    nets = ns.get("Networks") or {}
    primary = "bridge" if nm == "default" else nm
    if nm not in ("default", "bridge"):
        a += ["--network", nm]
    extras = []
    if nm not in ("host", "none") and not nm.startswith("container:"):
        extras = [n for n in nets if n != primary]
    for n, d in nets.items():
        ipam = (d or {}).get("IPAMConfig") or {}
        if ipam.get("IPv4Address") or ipam.get("IPv6Address"):
            bad.append("static IP on network " + n)

    if bad:
        print("; ".join(bad))
        sys.exit(3)
    open(outp + ".args", "w").write(q(a))
    open(outp + ".cmd", "w").write(q(cmd))
    open(outp + ".nets", "w").write(q(extras))

main()
PYEOF
}

verify_healthy() {   # $1 container name; 0 = healthy/running steadily, 1 = not
  local c="$1" tries=0 ok=0 st h
  while [ "$tries" -lt 40 ]; do
    tries=$((tries + 1)); sleep 3
    st="$(docker inspect --format '{{.State.Status}}' "$c" 2>/dev/null)"
    h="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$c" 2>/dev/null)"
    [ "$st" = "running" ] || return 1
    case "$h" in
      healthy)   return 0 ;;
      unhealthy) return 1 ;;
      "")        ok=$((ok + 1)); [ "$ok" -ge 3 ] && return 0 ;;
      *)         : ;;
    esac
  done
  return 1
}

# Replace a plain `docker run` container. Returns 0 updated, 1 rolled back/untouched, 2 manual needed.
swap_plain() {   # name ref oldid backup
  local name="$1" ref="$2" oldid="$3" prev rp rc reason OPT=() CMDA=() NETS=() n
  prev="${name}_prev_${TS}"
  have python3 || { echo "    python3 is not installed -> cannot rebuild the run command safely. MANUAL."; return 2; }
  docker inspect "$name" > "$OUT/.inspect.json" 2>/dev/null || { echo "    cannot inspect $name. MANUAL."; return 2; }
  docker image inspect "$oldid" > "$OUT/.imginspect.json" 2>/dev/null || { echo "    cannot inspect old image. MANUAL."; return 2; }
  write_reconstruct_py
  reason="$(python3 "$OUT/.reconstruct.py" "$OUT/.inspect.json" "$OUT/.imginspect.json" "$OUT/.rec" 2>&1)"; rc=$?
  if [ "$rc" -eq 3 ]; then echo "    unsupported settings ($reason) -> not safe to rebuild automatically. MANUAL."; return 2; fi
  if [ "$rc" -ne 0 ]; then echo "    could not analyse container config ($reason). MANUAL."; return 2; fi
  eval "OPT=($(cat "$OUT/.rec.args"))"; eval "CMDA=($(cat "$OUT/.rec.cmd"))"; eval "NETS=($(cat "$OUT/.rec.nets"))"
  rp="$(docker inspect --format '{{.HostConfig.RestartPolicy.Name}}{{if .HostConfig.RestartPolicy.MaximumRetryCount}}:{{.HostConfig.RestartPolicy.MaximumRetryCount}}{{end}}' "$name" 2>/dev/null)"
  [ -n "$rp" ] || rp="no"
  SWAP_RP="$rp"

  swap_rollback() {
    echo "    ROLLING BACK to the previous container ..."
    if docker inspect "$name" >/dev/null 2>&1; then
      docker stop -t 20 "$name" >/dev/null 2>&1
      docker update --restart=no "$name" >/dev/null 2>&1
      docker rename "$name" "${name}_failed_${TS}" >/dev/null 2>&1
    fi
    docker rename "$prev" "$name" >/dev/null 2>&1
    docker update --restart="$rp" "$name" >/dev/null 2>&1
    if docker start "$name" >/dev/null 2>&1 && verify_healthy "$name"; then
      echo "    rollback OK: old container '$name' is running again. Failed attempt kept as '${name}_failed_${TS}' for inspection."
    else
      echo "    !!! ROLLBACK COULD NOT CONFIRM HEALTH. Old container: '$prev' / '$name'. Failed new one: '${name}_failed_${TS}'. MANUAL ACTION REQUIRED NOW."
      flag "CRIT|Update of '$name' failed AND rollback not confirmed healthy - act immediately (see 06_image_updates.txt)."
    fi
  }

  echo "    stopping old container ..."
  docker stop -t 30 "$name" >/dev/null 2>&1 || { echo "    could not stop '$name'; nothing changed."; return 1; }
  docker rename "$name" "$prev" >/dev/null 2>&1 || { echo "    rename failed; restarting old."; docker start "$name" >/dev/null 2>&1; return 1; }
  docker update --restart=no "$prev" >/dev/null 2>&1 || { echo "    could not disable restart on old container."; swap_rollback; return 1; }
  echo "    creating new container from the updated image ..."
  if ! docker create --name "$name" ${OPT[@]+"${OPT[@]}"} --volumes-from "$prev" "$ref" ${CMDA[@]+"${CMDA[@]}"} >/dev/null 2>"$OUT/.create_err"; then
    echo "    docker create failed: $(tr '\n' ' ' < "$OUT/.create_err" | cut -c1-200)"; swap_rollback; return 1
  fi
  for n in ${NETS[@]+"${NETS[@]}"}; do
    docker network connect "$n" "$name" >/dev/null 2>&1 || { echo "    could not attach network $n"; swap_rollback; return 1; }
  done
  docker start "$name" >/dev/null 2>&1 || { echo "    new container failed to start"; swap_rollback; return 1; }
  echo "    waiting for the new container to be healthy (up to ~2 min) ..."
  verify_healthy "$name" || { echo "    new container is NOT healthy"; swap_rollback; return 1; }
  echo "    new container healthy. Old container kept STOPPED as '$prev' (restart policy disabled)."
  return 0
}

apply_compose() {   # name ref backup project service workdir cfgfiles
  local name="$1" ref="$2" backup="$3" project="$4" service="$5" workdir="$6" cfgfiles="$7" f cid files=()
  docker compose version >/dev/null 2>&1 || { echo "    'docker compose' (v2) plugin missing. MANUAL."; return 2; }
  [ -d "$workdir" ] || { echo "    compose directory '$workdir' not found on this host. MANUAL."; return 2; }
  local cf=(); IFS=',' read -ra cf <<< "$cfgfiles"
  for f in "${cf[@]}"; do [ -r "$f" ] || { echo "    compose file '$f' not readable. MANUAL."; return 2; }; files+=(-f "$f"); done
  echo "    docker compose up -d --no-deps $service (in $workdir) ..."
  if ! ( cd "$workdir" && docker compose -p "$project" "${files[@]}" up -d --no-deps --no-build --pull never "$service" ) >"$OUT/.compose_out" 2>&1; then
    echo "    compose failed: $(tail -3 "$OUT/.compose_out" | tr '\n' ' ' | cut -c1-200)"
  fi
  cid="$(docker ps -q --filter "label=com.docker.compose.project=$project" --filter "label=com.docker.compose.service=$service" | head -1)"
  if [ -n "$cid" ] && verify_healthy "$cid"; then
    echo "    service '$service' healthy on the new image. (Compose removed the old container; the old IMAGE is kept as $backup.)"
    return 0
  fi
  echo "    service unhealthy -> rolling back to $backup ..."
  docker tag "$backup" "$ref" >/dev/null 2>&1
  ( cd "$workdir" && docker compose -p "$project" "${files[@]}" up -d --no-deps --no-build --pull never --force-recreate "$service" ) >"$OUT/.compose_out" 2>&1
  cid="$(docker ps -q --filter "label=com.docker.compose.project=$project" --filter "label=com.docker.compose.service=$service" | head -1)"
  if [ -n "$cid" ] && verify_healthy "$cid"; then echo "    rollback OK (service runs the old image again)."
  else echo "    !!! rollback could not be confirmed. MANUAL ACTION REQUIRED (old image: $backup)."; flag "CRIT|Compose service '$service' update failed and rollback not confirmed - act immediately."; fi
  return 1
}

k8s_update_report() {
  hdr "KUBERNETES WORKLOADS (report only - this script never pulls or restarts cluster workloads)"
  echo "A restart can cause an outage, and images are pulled by the nodes, not by this script."
  L "workload images" "$KC get deploy,sts,ds -A -o custom-columns=KIND:.kind,NS:.metadata.namespace,NAME:.metadata.name,IMAGES:.spec.template.spec.containers[*].image"
  echo
  echo "Workloads using a MUTABLE tag (:latest or no tag) - these can silently change on restart:"
  $KC get deploy,sts,ds -A --no-headers -o custom-columns=NS:.metadata.namespace,NAME:.metadata.name,IMAGES:.spec.template.spec.containers[*].image 2>/dev/null \
    | awk '{ n=split($3,im,","); for(i=1;i<=n;i++){ t=im[i]; sub(/.*\//,"",t); if (t !~ /:/ || t ~ /:latest$/) printf "  %s/%s -> %s\n", $1,$2,im[i] } }' | sort -u | head -40
  echo
  echo "To roll out a newer image: update the tag in your manifest / Helm values / GitOps repo, or for mutable tags"
  echo "  kubectl rollout restart deployment/<name> -n <namespace>     (then: kubectl rollout status ...; undo: kubectl rollout undo ...)"
  return 0
}

sec_updates() {
  hdr "MODE"
  if [ "$APPLY" = 1 ]; then
    echo "APPLY: pull newer images AND replace the running containers (old container + old image are kept; auto-rollback if unhealthy)."
  else
    echo "PULL-ONLY: newer images are pulled and the previous image is preserved under a 'rollback-*' tag."
    echo "           Running containers are NOT touched. Re-run with --apply to also replace them."
  fi
  if [ "$DOCKER_OK" != 1 ]; then
    hdr "DOCKER"; echo "Not available - $DOCKER_NOTE"
    [ -n "$KC" ] && k8s_update_report
    return 0
  fi

  local ids cid info name ref imgid project service workdir cfgs newid backup repo st free root
  ids="$(T docker ps -q --no-trunc 2>/dev/null)"
  if [ -z "$ids" ]; then echo; echo "No running Docker containers - nothing to check."; [ -n "$KC" ] && k8s_update_report; return 0; fi

  root="$(docker info --format '{{.DockerRootDir}}' 2>/dev/null)"; [ -n "$root" ] || root="/var/lib/docker"
  [ -d "$root" ] || root="/"
  free="$(df -P --block-size=1G "$root" 2>/dev/null | awk 'NR==2{print $4+0}')"; [ -n "$free" ] || free=0
  echo; echo "Free space on Docker root ($root): ${free} GB (pulls are skipped below ${MIN_FREE_GB} GB)"

  declare -A PULL_ST PULL_ID
  local updated=0 manual=0 failed=0 uptodate=0 skipped=0
  local summary="$OUT/.upd_summary"; : > "$summary"
  local rollback_notes="$OUT/.upd_rollback"; : > "$rollback_notes"

  hdr "PER-CONTAINER RESULT"
  for cid in $ids; do
    info="$(docker inspect --format '{{.Name}}|{{.Config.Image}}|{{.Image}}|{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}|{{index .Config.Labels "com.docker.compose.project.working_dir"}}|{{index .Config.Labels "com.docker.compose.project.config_files"}}' "$cid" 2>/dev/null)"
    IFS='|' read -r name ref imgid project service workdir cfgs <<< "$info"
    name="${name#/}"
    echo; echo "* $name   image: $ref   (running ${imgid:7:12})" | cut -c1-220

    if [ -z "$ref" ]; then echo "    SKIPPED: cannot determine image reference."; skipped=$((skipped+1)); continue; fi
    case "$ref" in
      *@sha256:*) echo "    PINNED by digest -> intentionally not updated."; skipped=$((skipped+1)); printf '%s|%s|PINNED (digest)\n' "$name" "$ref" >> "$summary"; continue ;;
    esac
    if [[ "$ref" =~ ^(sha256:)?[0-9a-f]{12,64}$ ]]; then
      echo "    SKIPPED: container was started from a bare image ID (no tag to update)."; skipped=$((skipped+1)); printf '%s|%s|NO TAG\n' "$name" "$ref" >> "$summary"; continue
    fi
    if [ "$(docker image inspect --format '{{len .RepoDigests}}' "$imgid" 2>/dev/null)" = "0" ]; then
      echo "    SKIPPED: locally built image (never pulled from a registry) - update it through your build pipeline."; skipped=$((skipped+1)); printf '%s|%s|LOCAL BUILD\n' "$name" "$ref" >> "$summary"; continue
    fi

    if [ -z "${PULL_ST[$ref]+x}" ]; then
      if [ "$free" -lt "$MIN_FREE_GB" ]; then
        PULL_ST[$ref]="LOWDISK"
      else
        echo "    pulling $ref ..."
        if CMD_TIMEOUT=900 T docker pull "$ref" > "$OUT/.pull_out" 2>&1; then
          PULL_ST[$ref]="OK"; PULL_ID[$ref]="$(docker image inspect --format '{{.Id}}' "$ref" 2>/dev/null)"
        else
          PULL_ST[$ref]="FAIL:$(tail -1 "$OUT/.pull_out" | cut -c1-160)"
        fi
      fi
    fi
    st="${PULL_ST[$ref]}"
    case "$st" in
      LOWDISK) echo "    SKIPPED: only ${free} GB free (< ${MIN_FREE_GB} GB). Free space first."; failed=$((failed+1)); printf '%s|%s|SKIPPED low disk\n' "$name" "$ref" >> "$summary"; flag "WARN|Image update skipped for '$name': low disk space."; continue ;;
      FAIL:*)  echo "    PULL FAILED: ${st#FAIL:}"; failed=$((failed+1)); printf '%s|%s|PULL FAILED\n' "$name" "$ref" >> "$summary"; flag "WARN|Could not pull '$ref' (registry unreachable or auth needed)."; continue ;;
    esac
    newid="${PULL_ID[$ref]}"
    if [ -z "$newid" ]; then echo "    could not read pulled image id."; failed=$((failed+1)); continue; fi
    if [ "$newid" = "$imgid" ]; then
      echo "    UP TO DATE (registry has nothing newer for this tag)."; uptodate=$((uptodate+1)); printf '%s|%s|up to date\n' "$name" "$ref" >> "$summary"; continue
    fi

    repo="$(image_repo "$ref")"; backup="${repo}:rollback-${TS}-${imgid:7:12}"
    if ! docker tag "$imgid" "$backup" >/dev/null 2>&1; then
      echo "    NEW VERSION PULLED (${newid:7:12}) but the previous image could not be tagged for rollback -> NOT applying."
      failed=$((failed+1)); printf '%s|%s|new pulled, rollback tag failed\n' "$name" "$ref" >> "$summary"; continue
    fi
    echo "    NEW VERSION AVAILABLE and PULLED: ${newid:7:12}"
    echo "    previous image preserved as: $backup"
    if [ "$APPLY" != 1 ]; then
      updated=$((updated+1)); printf '%s|%s|new image pulled (container not restarted)\n' "$name" "$ref" >> "$summary"
      flag "INFO|New image pulled for '$name' ($ref). Container NOT restarted (run with --apply to replace it)."
      continue
    fi
    echo "    applying update ..."
    local rc
    if [ -n "$project" ] && [ -n "$service" ]; then
      apply_compose "$name" "$ref" "$backup" "$project" "$service" "$workdir" "$cfgs"; rc=$?
    else
      swap_plain "$name" "$ref" "$imgid" "$backup"; rc=$?
    fi
    case "$rc" in
      0) echo "    RESULT: UPDATED"; updated=$((updated+1)); printf '%s|%s|UPDATED\n' "$name" "$ref" >> "$summary"
         flag "INFO|'$name' updated to the new image; previous version kept (see 06_image_updates.txt for rollback/cleanup)."
         if [ -n "$project" ]; then
           printf '%s\n  rollback : docker tag %s %s && (cd %s && docker compose -p %s up -d --no-deps --force-recreate %s)\n  cleanup  : docker rmi %s   (only after you confirm the new version is good)\n' "$name:" "$backup" "$ref" "$workdir" "$project" "$service" "$backup" >> "$rollback_notes"
         else
           printf '%s\n  rollback : docker stop %s && docker rename %s %s_new && docker rename %s_prev_%s %s && docker update --restart=%s %s && docker start %s\n  cleanup  : docker rm %s_prev_%s ; docker rmi %s   (only after you confirm the new version is good)\n' "$name:" "$name" "$name" "$name" "$name" "$TS" "$name" "$SWAP_RP" "$name" "$name" "$name" "$TS" "$backup" >> "$rollback_notes"
         fi ;;
      2) echo "    RESULT: MANUAL ACTION NEEDED - new image is pulled and the old one is preserved; container left running as-is."
         manual=$((manual+1)); printf '%s|%s|MANUAL (new image pulled)\n' "$name" "$ref" >> "$summary"
         flag "WARN|'$name' needs a MANUAL update (automatic replacement not safe for its configuration)." ;;
      *) echo "    RESULT: UPDATE FAILED -> previous version restored."
         failed=$((failed+1)); printf '%s|%s|FAILED, rolled back\n' "$name" "$ref" >> "$summary"
         flag "WARN|Update of '$name' failed health check and was rolled back." ;;
    esac
  done

  hdr "SUMMARY OF STEP 7"
  echo "up to date: $uptodate | new version pulled/updated: $updated | manual needed: $manual | failed/skipped(error): $failed | skipped(by design): $skipped"
  echo; echo "CONTAINER | IMAGE | RESULT"; sed 's/|/ | /g' "$summary" | sed 's/^/  /'
  if [ -s "$rollback_notes" ]; then
    echo; echo "HOW TO ROLL BACK / CLEAN UP (nothing is removed automatically - a human decides):"; sed 's/^/  /' "$rollback_notes"
  fi
  echo; echo "Rollback images currently kept on this host:"
  docker image ls --format '  {{.Repository}}:{{.Tag}}  ({{.Size}})' 2>/dev/null | grep 'rollback-' || echo "  (none)"
  [ -n "$KC" ] && k8s_update_report
  return 0
}

# ============================ summary + driver =============================
write_summary() {
  {
    echo "INFRASTRUCTURE AUDIT SUMMARY"
    echo "============================"
    echo "Host     : $(hostname 2>/dev/null)"
    echo "Time     : $(date '+%F %T %Z')"
    echo "Audited  : as $(id -un)$([ "$(id -u)" -ne 0 ] && echo ' (non-root: limited visibility)')"
    echo "Docker   : $( [ "$DOCKER_OK" = 1 ] && echo yes || echo "no - $DOCKER_NOTE" )"
    echo "K8s      : $( [ -n "$KC" ] && echo "yes - $KNOTE" || echo "no - $KNOTE" )"
    echo "Step 7   : $( [ "$APPLY" = 1 ] && echo 'pull + replace containers (--apply)' || echo 'pull only (containers untouched)' )"
    echo
    echo "FINDINGS"
    echo "--------"
    local lvl m n=0
    for lvl in CRIT WARN INFO; do
      while IFS='|' read -r l m; do
        [ "$l" = "$lvl" ] || continue; n=$((n+1)); printf '[%s] %s\n' "$lvl" "$m"
      done < "$FLAGS"
    done
    [ "$n" -eq 0 ] && echo "No threshold was breached."
    echo
    echo "SECTION STATUS (every requirement must show OK)"
    echo "-----------------------------------------------"
    local f st
    while IFS='|' read -r f st; do printf '  %-30s %s\n' "$f" "$st"; done < "$STATUS"
    echo
    echo "FILES"
    echo "-----"
    echo "  01_instance_resources.txt  CPU / RAM / storage, load, biggest directories"
    echo "  02_images_pods_logs.txt    images, pods, logs: size, in use?, safe to delete? (advice only)"
    echo "  03_ports_licenses.txt      port bindings (host/docker/k8s) and image licence info"
    echo "  04_network_outbound.txt    interfaces, outbound calls (host + containers), inbound clients"
    echo "  05_logins.txt              IPs that logged in (count + first/last seen), failed attempts"
    echo "  06_image_updates.txt       newer images, what was pulled/replaced, rollback commands"
    echo "  07_connection_health.txt   packet loss, retransmits, stuck/repeated connections, restart loops"
  } > "$OUT/00_summary.txt"
}

SECNO=0
run_section() {   # file title function
  local file="$1" title="$2" fn="$3" rc
  SECNO=$((SECNO + 1))
  echo "[$SECNO/7] $title ..."
  ( "$fn" ) > "$OUT/$file" 2>&1
  rc=$?
  if [ "$rc" -ne 0 ]; then
    printf '%s|FAILED (exit %s) - partial output kept\n' "$file" "$rc" >> "$STATUS"
    flag "CRIT|Section '$title' crashed (exit $rc); see $file."
  elif [ ! -s "$OUT/$file" ]; then
    printf '%s|FAILED (empty output)\n' "$file" >> "$STATUS"
    flag "CRIT|Section '$title' produced no output."
  else
    printf '%s|OK\n' "$file" >> "$STATUS"
  fi
}

echo "Audit started $(date '+%F %T') on $(hostname) as $(id -un)"
detect_tools
echo "  docker: $([ "$DOCKER_OK" = 1 ] && echo yes || echo no) | kubernetes: $([ -n "$KC" ] && echo yes || echo no) | crictl: $([ -n "$CRI" ] && echo yes || echo no)"

run_section 01_instance_resources.txt "Instance CPU / RAM / storage"            sec_resources
run_section 02_images_pods_logs.txt   "Images / pods / logs: usage and safety"  sec_containers
run_section 03_ports_licenses.txt     "Port bindings and licences"              sec_ports
run_section 04_network_outbound.txt   "Network and outbound calls"              sec_network
run_section 05_logins.txt             "Logged-in IPs and timing"                sec_logins
run_section 07_connection_health.txt  "Packet loss / repeated connections"      sec_health
run_section 06_image_updates.txt      "Image updates (pull, keep previous)"     sec_updates

write_summary
rm -f "$OUT"/.[a-zA-Z_]* 2>/dev/null
chmod -R u+rwX,go+rX "$OUT" 2>/dev/null
[ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER" "$OUT" 2>/dev/null
echo "Audit finished $(date '+%F %T')"
exit 0
__REMOTE_PAYLOAD__
}

main "$@"
