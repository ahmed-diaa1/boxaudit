#!/usr/bin/env bash
# boxaudit - ten checks on a Linux box
# prints a readable report and never prints a pass it did not verify

set -uo pipefail

OK=0
ATT=0
SKIP=0
INFO=0

line() { printf '%s\n' "------------------------------------------------------------"; }

verdict() {
  case "$1" in
    ok)    OK=$((OK+1));    printf '  verdict: ok - %s\n' "$2" ;;
    att)   ATT=$((ATT+1));  printf '  verdict: attention - %s\n' "$2" ;;
    skip)  SKIP=$((SKIP+1)); printf '  verdict: skipped - %s\n' "$2" ;;
    info)  INFO=$((INFO+1)); printf '  verdict: review - %s\n' "$2" ;;
  esac
}

have() { command -v "$1" >/dev/null 2>&1; }

echo "boxaudit"
echo "host: $(uname -n 2>/dev/null || echo unknown)"
echo "kernel: $(uname -r 2>/dev/null || echo unknown)"
echo "date: $(date -u '+%Y-%m-%d %H:%M UTC' 2>/dev/null || echo unknown)"
echo "user: $(id -un 2>/dev/null || echo unknown)"
echo

line
echo "1 identity"
if have id; then
  id 2>/dev/null | sed 's/^/  /'
  if [ "$(id -u 2>/dev/null)" = "0" ]; then
    verdict att "you are running as root and everything below was changed by that"
  else
    verdict ok "not running as root"
  fi
else
  verdict skip "id is not installed"
fi

line
echo "2 listening services"
if have ss; then
  ss -tulpn 2>/dev/null | sed -n '1,20p' | sed 's/^/  /'
  COUNT=$(ss -tulpn 2>/dev/null | awk 'NR>1 && $1=="tcp" && $2=="LISTEN"' | wc -l)
  WIDE=$(ss -tulpn 2>/dev/null | awk 'NR>1 && $2=="LISTEN" && ($5 ~ /^\*:/ || $5 ~ /^0\.0\.0\.0:/ || $5 ~ /^\[::\]:/)' | wc -l)
  echo "  tcp listeners: $COUNT"
  echo "  listeners on every address: $WIDE"
  if [ "$WIDE" -gt 0 ]; then
    verdict att "$WIDE service(s) accept connections on every address - confirm each one is needed"
  else
    verdict ok "nothing is listening on every address"
  fi
else
  verdict skip "ss is not installed so the listening services were not checked"
fi

line
echo "3 files with the setuid bit"
if have find; then
  LIST=$(find / -perm -4000 -type f 2>/dev/null | sort)
  N=$(printf '%s\n' "$LIST" | grep -c . || true)
  printf '%s\n' "$LIST" | sed 's/^/  /'
  echo "  count: $N"
  verdict info "$N file(s) run with another user's privileges - each one needs a reason you know"
else
  verdict skip "find is not installed"
fi

line
echo "4 files anyone can write in shared directories"
if have find; then
  WW=$(find /tmp /var/tmp /home -xdev -perm -0002 -type f 2>/dev/null | head -50)
  N=$(printf '%s\n' "$WW" | grep -c . || true)
  printf '%s\n' "$WW" | sed 's/^/  /'
  echo "  count: $N"
  if [ "$N" -gt 0 ]; then
    verdict att "$N world writable file(s) - any local user can change them"
  else
    verdict ok "no world writable files in the directories checked"
  fi
else
  verdict skip "find is not installed"
fi

line
echo "5 permissions on the sensitive files"
if have stat; then
  for f in /etc/passwd /etc/shadow /etc/sudoers; do
    if [ -e "$f" ]; then
      MODE=$(stat -c '%a' "$f" 2>/dev/null)
      OWNER=$(stat -c '%U:%G' "$f" 2>/dev/null)
      printf '  %-16s mode %s owner %s\n' "$f" "$MODE" "$OWNER"
    else
      printf '  %-16s not present\n' "$f"
    fi
  done
  SH=$(stat -c '%a' /etc/shadow 2>/dev/null || echo none)
  if [ "$SH" = "none" ]; then
    verdict skip "/etc/shadow is not readable by this user so its mode was not checked"
  else
    case "$SH" in
      640|600|000) verdict ok "/etc/shadow is not readable by other users" ;;
      *) verdict att "/etc/shadow mode is $SH which is wider than 640" ;;
    esac
  fi
else
  verdict skip "stat is not installed"
fi

line
echo "6 pending updates"
if have apt-get && have apt; then
  UPD=$(apt list --upgradable 2>/dev/null | sed -n '2,$p' | grep -c . || true)
  echo "  apt is present"
  echo "  packages with a pending update: $UPD"
  if [ "$UPD" -gt 0 ]; then
    verdict att "$UPD package(s) can be updated - run apt update first for a true count"
  else
    verdict ok "nothing pending in the local package list"
  fi
elif have dnf; then
  echo "  dnf is present"
  verdict skip "dnf was found but this script only reads the apt list"
else
  verdict skip "no supported package manager found"
fi

line
echo "7 ssh keys in the home directory"
if [ -d "$HOME/.ssh" ]; then
  ls -l "$HOME/.ssh" 2>/dev/null | sed 's/^/  /'
  BAD=0
  for k in "$HOME"/.ssh/id_*; do
    case "$k" in
      *.pub) continue ;;
    esac
    [ -e "$k" ] || continue
    M=$(stat -c '%a' "$k" 2>/dev/null)
    if [ "$M" != "600" ]; then BAD=$((BAD+1)); fi
  done
  if [ "$BAD" -gt 0 ]; then
    verdict att "$BAD private key(s) readable by someone other than you"
  else
    verdict ok "no private key with loose permissions found"
  fi
else
  verdict ok "no ssh directory in the home directory"
fi

line
echo "8 logs"
if [ -d /var/log ]; then
  ls -lt /var/log 2>/dev/null | sed -n '1,6p' | sed 's/^/  /'
  if [ -f /var/log/auth.log ]; then
    verdict ok "auth log is present"
  else
    verdict info "no /var/log/auth.log - this box may use the systemd journal or not record logins"
  fi
else
  verdict skip "/var/log is not present"
fi

line
echo "9 disk encryption"
if have lsblk; then
  lsblk -o NAME,FSTYPE,SIZE,MOUNTPOINT 2>/dev/null | sed 's/^/  /'
  if lsblk -o FSTYPE 2>/dev/null | grep -q crypto_LUKS; then
    verdict ok "at least one device is encrypted with LUKS"
  else
    verdict att "no LUKS device found - a stolen disk gives up everything on it"
  fi
else
  verdict skip "lsblk is not installed so encryption was not checked"
fi

line
echo "10 firewall"
if have ufw; then
  ufw status 2>/dev/null | sed 's/^/  /' || verdict skip "ufw is installed but not readable without root"
  verdict info "read the ufw output above"
elif have nft; then
  verdict skip "nft is installed but the ruleset needs root to read"
elif have iptables; then
  verdict skip "iptables is installed but the ruleset needs root to read"
else
  verdict skip "no firewall tool found on this box"
fi

line
echo "summary"
echo "  ok: $OK"
echo "  attention: $ATT"
echo "  review: $INFO"
echo "  skipped: $SKIP"
if [ "$ATT" -gt 0 ]; then
  echo "  result: findings to look at"
  exit 1
fi
echo "  result: nothing raised by the checks that could run"
exit 0
