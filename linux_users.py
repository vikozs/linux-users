#!/usr/bin/env python3
"""
linux_users.py — account and access lifecycle audit and remediation for RHEL 9.

Sixth tool in the family (linux-audit, linux-harden, linux-diskspace,
linux-patch, linux-certs). Reuses ssh_exec.py and xlsx_safe.py.

Two modes:

    discover   Enumerate local accounts (passwd + shadow aging + last login),
               sudoers, and per-user authorized_keys. Flag duplicate UID 0,
               empty passwords, never-expiring passwords, and stale accounts.
               Write a plan (JSON) and a report (xlsx). Changes nothing.

    apply      Lock (and optionally expire) the stale accounts a plan proposes,
               RE-VALIDATING against live last-login first so an account that
               logged in since discover drops out. Never deletes an account.

Safety
------
  * Protected accounts are never touched: root, every UID < 1000, the account
    you connect as, and anything named with --protect.
  * apply only ever locks or expires. It never runs userdel, and it never
    removes SSH keys or edits sudoers. Those are report-only in this release.
  * An account whose last login cannot be determined is never auto-locked.

Run artifacts (plan JSON, xlsx) list your accounts. Keep them out of version
control (see .gitignore). Shadow hashes are never collected or written.
"""

import argparse
import datetime as _dt
import json
import os
import re
import stat
import sys

from ssh_exec import SSHConfig, host_label, parse_hosts, run_fleet, run_one

__version__ = "1.1.0"
BUILD = "2026-12-30.1.1.0"

PLAN_SCHEMA = "linux-users.account-plan"
RESULT_SCHEMA = "linux-users.apply-result"
SCHEMA_VERSION = "1.1"

EXIT_OK, EXIT_USAGE, EXIT_INCOMPLETE, EXIT_INTERRUPTED = 0, 2, 3, 130

STALE_DAYS_DEFAULT = 90
LOGIN_UID_MIN = 1000
# An empty shell field is not here: it means /bin/sh.
NOLOGIN_SHELLS = {d + "/" + name for name, dirs in (
    ("nologin", ("/sbin", "/usr/sbin", "/bin", "/usr/bin")),
    ("false", ("/bin", "/usr/bin")), ("sync", ("/bin", "/usr/bin")),
    ("shutdown", ("/sbin", "/usr/sbin")), ("halt", ("/sbin", "/usr/sbin")))
    for d in dirs}
WEAK_KEY_TYPES = {"ssh-dss"}          # DSA is deprecated/disabled in RHEL 9
# Names apply will act on. Anything else is reported, never passed to usermod.
SAFE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@\\+-]*\$?")


# ---------------------------------------------------------------------------
# Remote collector
# ---------------------------------------------------------------------------

DISCOVER_SCRIPT = r"""
set -u
export LC_ALL=C          # dates and messages are parsed below
now=$(date +%s)
echo "===FACTS==="
echo "hostname=$(hostname -f 2>/dev/null || hostname)"
echo "distro=$( (. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME") || echo unknown)"
echo "now_epoch=$now"
echo "login_user=${SUDO_USER:-$(id -un 2>/dev/null)}"

# What could not be read ends up here, so that it is not mistaken for "clean".
problems=""
problem() { problems="$problems$1
"; }
[ "$(id -u)" = 0 ] || problem "not run as root: keys of other accounts are not visible"

echo "===PASSWD==="
getent passwd

echo "===GROUPS==="
getent group | awk -F: '{print $1 "|" $3 "|" $4}'

echo "===SHADOW==="
# name|status|max_days|last_change_days|expires_day ; NEVER emit the hash
shadow=$(getent shadow 2>/dev/null | while IFS=: read -r name pw lastchg mn mx warn inact expire rest; do
  case "$pw" in
    "")        st=empty ;;
    "!"*|"*"*) st=locked ;;
    *)         st=set ;;
  esac
  echo "$name|$st|${mx:-}|${lastchg:-}|${expire:-}"
done)
if [ -n "$shadow" ]; then printf '%s\n' "$shadow"
else problem "shadow is not readable: password states are unknown"; fi

echo "===LASTLOG==="
# user|never | user|unknown | user|<days since last login>
command -v lastlog >/dev/null 2>&1 || problem "lastlog is not installed: last logins are unknown"
lastlog 2>/dev/null | tail -n +2 | while IFS= read -r line; do
  u=$(printf '%s' "$line" | awk '{print $1}')
  [ -z "$u" ] && continue
  case "$line" in
    *"Never logged in"*) echo "$u|never" ;;
    *)
      d=$(printf '%s' "$line" | awk '{print $(NF-5),$(NF-4),$(NF-3),$(NF-2),$(NF-1),$NF}')
      ep=$(date -d "$d" +%s 2>/dev/null || echo "")
      if [ -n "$ep" ]; then echo "$u|$(( (now - ep) / 86400 ))"; else echo "$u|unknown"; fi
      ;;
  esac
done

echo "===SUDOERS==="
# Follows includes the way sudo does. "#1001" is a rule for a UID, not a
# comment. Of the Defaults only those that drop the password are of interest.
seen=" "
sudoers_file() {
  case "$seen" in *" $1 "*) return ;; esac
  seen="$seen$1 "
  if [ ! -r "$1" ]; then problem "$1 is not readable"; return; fi
  while IFS= read -r e; do
    case "$e" in
      "@includedir "*|"#includedir "*) sudoers_dir "${e#* }" ;;
      "@include "*|"#include "*)
        inc=${e#* }
        case "$inc" in /*) ;; *) inc="$(dirname "$1")/$inc" ;; esac
        sudoers_file "$inc" ;;
      *) printf '%s|%s\n' "$1" "$e" ;;
    esac
  done <<EOF
$(awk '{ sub(/\r$/, "") }
       /\\$/ { sub(/\\$/, ""); buf = buf $0; next }
       { line = buf $0; buf = ""
         gsub(/[ \t]+/, " ", line); sub(/^ /, "", line); sub(/ $/, "", line)
         if (line ~ /^#[0-9]/ || line ~ /^[#@]include(dir)? /) print line
         else if (line ~ /^(#|$)/) next
         else if (line !~ /^Defaults/ || line ~ /!authenticate/) print line }' "$1" 2>/dev/null)
EOF
}
sudoers_dir() {
  [ -d "$1" ] || return
  if [ ! -r "$1" ] || [ ! -x "$1" ]; then problem "$1 is not readable"; return; fi
  for f in "$1"/*; do
    case "${f##*/}" in *.*|*"~") continue ;; esac     # sudo skips these too
    [ -f "$f" ] && sudoers_file "$f"
  done
}
if [ -e /etc/sudoers ]; then sudoers_file /etc/sudoers; else sudoers_dir /etc/sudoers.d; fi

echo "===KEYS==="
# user|type|comment ; the key itself is not emitted
while IFS=: read -r name pw uid gid gecos home shell; do
  [ -n "$home" ] || continue
  for kf in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
    [ -f "$kf" ] || continue
    if [ ! -r "$kf" ]; then problem "$kf is not readable"; continue; fi
    KEYS_OF=$name awk '
      { sub(/\r$/, "") }
      /^[ \t]*(#|$)/ { next }
      { for (i = 1; i < NF; i++)
          if ($i ~ /^(ssh-|ecdsa-|sk-)[A-Za-z0-9@.-]+$/ && $(i + 1) ~ /^AAAA/) {
            c = ""
            for (j = i + 2; j <= NF; j++) c = c (c == "" ? "" : " ") $j
            print ENVIRON["KEYS_OF"] "|" $i "|" c
            next } }' "$kf"
  done
done <<EOF
$(getent passwd)
EOF

echo "===PROBLEMS==="
printf '%s' "$problems"
echo "===END==="
"""


def build_lock_script(users, expire):
    """Print user|lock result|expire result for every account.

    An account that could not be locked is left as it was, so it is not expired
    either.
    """
    lines = ["set -u", 'echo "===LOCK==="']
    for u in users:
        q = _shquote(u)
        lines.append("lock=fail; expire=-")
        lines.append("if usermod -L %s 2>/dev/null; then lock=ok; fi" % q)
        if expire:
            lines.append('if [ "$lock" = ok ]; then '
                         "if chage -E 1 %s >/dev/null 2>&1; then expire=ok; "
                         "else expire=fail; fi; fi" % q)
        lines.append('printf "%%s|%%s|%%s\\n" %s "$lock" "$expire"' % q)
    lines.append('echo "===END==="')
    return "\n".join(lines) + "\n"


def _shquote(s):
    if re.fullmatch(r"[A-Za-z0-9._-]+", s or ""):
        return s
    return "'" + str(s).replace("'", "'\\''") + "'"


# ---------------------------------------------------------------------------
# Parsers (pure)
# ---------------------------------------------------------------------------

def split_sections(stdout):
    out, cur = {}, None
    # Not splitlines(): it also breaks on \f, \v, \x1c-\x1e and U+0085, which the
    # remote shell does not, so remote data could forge a section header.
    for line in stdout.split("\n"):
        s = line.strip()
        m = re.match(r"^===([A-Z]+)===$", s)
        if m:
            cur = m.group(1)
            out.setdefault(cur, [])
            continue
        if cur is not None:
            out[cur].append(line)
    return out


def parse_facts(lines):
    d = {}
    for line in lines:
        if "=" in line:
            k, v = line.split("=", 1)
            d[k.strip()] = v.strip()
    return d


def parse_passwd(lines):
    out = {}
    for line in lines:
        parts = line.split(":")
        if len(parts) < 7:
            continue
        name, _pw, uid, gid, gecos, home, shell = parts[:7]
        try:
            uid_i, gid_i = int(uid), int(gid)
        except ValueError:
            continue
        out[name] = {"name": name, "uid": uid_i, "gid": gid_i, "gecos": gecos,
                     "home": home, "shell": shell}
    return out


def parse_shadow(lines):
    out = {}
    for line in lines:
        parts = line.split("|")
        if len(parts) not in (4, 5):
            continue
        name, status, mx, lastchg = parts[:4]
        out[name] = {"pw_status": status,
                     "max_days": _int(mx),
                     "last_change_days": _int(lastchg),
                     "expires_day": _int(parts[4]) if len(parts) == 5 else None}
    return out


def parse_lastlog(lines):
    out = {}
    for line in lines:
        parts = line.split("|")
        if len(parts) != 2:
            continue
        user, val = parts
        if val == "never":
            out[user] = {"never": True, "days": None, "known": True}
        elif val == "unknown":
            out[user] = {"never": False, "days": None, "known": False}
        else:
            d = _int(val)
            out[user] = {"never": False, "days": d, "known": d is not None}
    return out


def parse_sudoers(lines):
    out = []
    for line in lines:
        if "|" not in line:
            continue
        src, entry = line.split("|", 1)
        entry = entry.strip()
        out.append({"source": src, "entry": entry,
                    "nopasswd": "NOPASSWD" in entry.upper()
                    or bool(re.match(r"Defaults.*!\s*authenticate", entry))})
    return out


def parse_groups(lines):
    """name|gid|member,member -> {name: {"gid": ..., "members": [...]}}"""
    out = {}
    for line in lines:
        parts = line.split("|")
        if len(parts) == 3:
            out[parts[0]] = {"gid": _int(parts[1]),
                             "members": [m for m in parts[2].split(",") if m]}
    return out


def sudo_accounts(sudoers, passwd, groups):
    """Names of the local accounts that a sudoers rule names.

    Understands lists, groups (also as primary group), UIDs, User_Alias, ALL and
    negation. It does not weigh what a rule allows, or on which host.
    """
    aliases, rules = {}, []
    for s in sudoers:
        entry = re.sub(r"\s*,\s*", ",", s["entry"])
        if re.match(r"Defaults|(Runas|Host|Cmnd|Cmd)_Alias\b", entry):
            continue
        m = re.match(r"User_Alias\s+(.*)", entry)
        if m:
            for part in re.split(r"\s*:\s*(?=[A-Z][A-Z0-9_]*\s*=)", m.group(1)):
                name, _, members = part.partition("=")
                aliases[name.strip()] = members.strip()
        elif "=" in entry:
            rules.append(re.sub(r"!\s+", "!", entry))

    def members(users, active=()):
        found = set()
        for item in re.findall(r'(?:[^,\\"]|\\.|"[^"]*")+', users):
            item = item.strip()
            negated = item.startswith("!")
            item = item.lstrip("! ").replace('"', "")
            item = re.sub(r"\\(.)", r"\1", item)
            if item == "ALL":
                names = set(passwd)
            elif item in aliases and item not in active:
                names = members(aliases[item], active + (item,))
            elif item.startswith("%"):
                ref = item[1:]
                gid = (_int(ref[1:]) if ref.startswith("#")
                       else groups.get(ref, {}).get("gid"))
                names = {n for g in groups.values() if gid is not None and g["gid"] == gid
                         for n in g["members"]}
                names |= {n for n, p in passwd.items() if gid is not None and p["gid"] == gid}
            elif item.startswith("#"):
                names = {n for n, p in passwd.items() if p["uid"] == _int(item[1:])}
            else:
                names = {item}
            found = found - names if negated else found | names
        return found

    capable = set()
    for rule in rules:
        # The user list ends at the first space that is not quoted or escaped.
        m = re.match(r'(?:[^\s\\"]|\\.|"[^"]*")+', rule)
        if m:
            capable |= members(m.group(0))
    return capable & set(passwd)


def parse_keys(lines):
    out = []
    for line in lines:
        parts = line.split("|", 2)
        if len(parts) != 3:
            continue
        user, typ, comment = parts
        out.append({"user": user, "type": typ, "comment": comment,
                    "weak": typ in WEAK_KEY_TYPES})
    return out


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Account model + checks (pure)
# ---------------------------------------------------------------------------

def is_login_shell(shell):
    return shell not in NOLOGIN_SHELLS


def is_protected(name, uid, service_user, protect):
    return (name == "root" or uid == 0 or uid < LOGIN_UID_MIN
            or name == service_user or name in protect)


def account_flags(acc):
    flags = []
    if acc["pw_status"] == "empty":
        flags.append("empty password")
    if acc["pw_status"] == "unknown" and acc["is_login"]:
        flags.append("password state unknown")
    elif (acc["max_days"] in (None, 99999) or (acc["max_days"] or 0) < 0) \
            and acc["is_login"]:
        flags.append("password never expires")
    if acc["is_login"] and acc["pw_status"] == "locked":
        flags.append("login shell but password locked")
    if acc["expired"]:
        flags.append("account expired")
    if acc["last_login"]["never"] and acc["is_login"] and acc["uid"] >= LOGIN_UID_MIN:
        flags.append("never logged in")
    if not SAFE_NAME.fullmatch(acc["name"]):
        flags.append("unusual account name (never auto-locked)")
    return flags


def build_accounts(sections, service_user, protect, stale_days, today=None):
    passwd = parse_passwd(sections.get("PASSWD", []))
    shadow = parse_shadow(sections.get("SHADOW", []))
    lastlog = parse_lastlog(sections.get("LASTLOG", []))
    sudoers = parse_sudoers(sections.get("SUDOERS", []))
    sudo_capable = sudo_accounts(sudoers, passwd,
                                 parse_groups(sections.get("GROUPS", [])))

    accounts = []
    for name, p in passwd.items():
        sh = shadow.get(name, {})
        ll = lastlog.get(name, {"never": False, "days": None, "known": False})
        acc = {
            "name": name, "uid": p["uid"], "gid": p["gid"],
            "home": p["home"], "shell": p["shell"], "gecos": p["gecos"],
            "pw_status": sh.get("pw_status", "unknown"),
            "max_days": sh.get("max_days"),
            "last_change_days": sh.get("last_change_days"),
            "last_login": ll,
            "is_login": is_login_shell(p["shell"]),
            "sudo_capable": name in sudo_capable,
        }
        expires = sh.get("expires_day")
        acc["expired"] = (expires is not None and expires >= 0
                          and today is not None and expires <= today)
        acc["protected"] = is_protected(name, p["uid"], service_user, protect)
        acc["flags"] = account_flags(acc)
        acc["stale"] = bool(
            acc["is_login"] and acc["uid"] >= LOGIN_UID_MIN
            and not acc["protected"]
            and SAFE_NAME.fullmatch(name)
            and ll.get("known") and ll.get("days") is not None
            and ll["days"] > stale_days
            # nothing is left to do for an account that is locked and expired
            and not (acc["pw_status"] == "locked" and acc["expired"]))
        accounts.append(acc)
    accounts.sort(key=lambda a: a["uid"])
    return accounts, sudoers


def fleet_checks(accounts):
    """Return dict of cross-account issues."""
    from collections import defaultdict
    by_uid = defaultdict(list)
    for a in accounts:
        by_uid[a["uid"]].append(a["name"])
    dup_uid0 = sorted(by_uid.get(0, []))
    dup_uids = {uid: names for uid, names in by_uid.items()
                if uid != 0 and len(names) > 1}
    empties = [a["name"] for a in accounts if a["pw_status"] == "empty"]
    return {
        "duplicate_uid0": dup_uid0 if len(dup_uid0) > 1 else [],
        "duplicate_uids": {str(k): sorted(v) for k, v in dup_uids.items()},
        "empty_passwords": empties,
    }


# ---------------------------------------------------------------------------
# Host records / plan
# ---------------------------------------------------------------------------

def issue_rows(sudoers, checks):
    """The findings on the Issues sheet: (issue, detail, high severity)."""
    rows = []
    if checks.get("duplicate_uid0"):
        rows.append(("duplicate UID 0", ", ".join(checks["duplicate_uid0"]), True))
    for uid, names in checks.get("duplicate_uids", {}).items():
        rows.append(("duplicate UID %s" % uid, ", ".join(names), False))
    if checks.get("empty_passwords"):
        rows.append(("empty password", ", ".join(checks["empty_passwords"]), True))
    for s in sudoers:
        if s["entry"].startswith("Defaults") and s["nopasswd"]:
            rows.append(("sudo without a password by default",
                         "%s: %s" % (s["source"], s["entry"]), True))
    return rows


def host_record(res, service_user, protect, stale_days):
    if not res.ok:
        return {"host": res.host, "reachable": False, "error": res.error,
                "facts": {}, "accounts": [], "sudoers": [], "keys": [],
                "checks": {}, "candidates": [], "problems": [],
                "counts": {"accounts": 0, "stale": 0, "issues": 0}}
    sec = split_sections(res.stdout)
    facts = parse_facts(sec.get("FACTS", []))
    # The account this very session logged in as, whatever -u or the plan says.
    protect = set(protect) | {facts["login_user"]} if facts.get("login_user") \
        else set(protect)
    epoch = _int(facts.get("now_epoch"))
    accounts, sudoers = build_accounts(sec, service_user, protect, stale_days,
                                       None if epoch is None else epoch // 86400)
    keys = parse_keys(sec.get("KEYS", []))
    checks = fleet_checks(accounts)
    candidates = [{"user": a["name"], "uid": a["uid"],
                   "last_login_days": a["last_login"]["days"],
                   # with a locked password only --expire has something to do
                   "action": ("expire_account" if a["pw_status"] == "locked"
                              else "lock_account")}
                  for a in accounts if a["stale"]]
    problems = [p.strip() for p in sec.get("PROBLEMS", []) if p.strip()]
    if "END" not in sec:
        problems.append("the collection was cut off before its end")
    return {
        "host": res.host,
        "hostname": facts.get("hostname", res.host),
        "reachable": True, "error": None, "facts": facts,
        "accounts": accounts, "sudoers": sudoers, "keys": keys,
        "checks": checks, "candidates": candidates, "problems": problems,
        "counts": {"accounts": len(accounts), "stale": len(candidates),
                   "issues": len(issue_rows(sudoers, checks)),
                   "flagged": sum(1 for a in accounts if a["flags"]),
                   "weak_keys": sum(1 for k in keys if k["weak"])},
    }


def _now():
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


def build_plan(records, stale_days, service_user, protect):
    ok = [r for r in records if r["reachable"]]
    return {
        "schema": PLAN_SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "generated": _now(),
        "generator": {"tool": "linux-users", "version": __version__, "build": BUILD},
        "options": {"stale_days": stale_days, "service_user": service_user,
                    "protect": sorted(protect)},
        "summary": {
            "hosts_total": len(records),
            "hosts_reachable": len(ok),
            "hosts_failed": len(records) - len(ok),
            "hosts_incomplete": sum(1 for r in ok if r["problems"]),
            "accounts_total": sum(r["counts"]["accounts"] for r in ok),
            "stale_candidates": sum(r["counts"]["stale"] for r in ok),
            "issues": sum(r["counts"]["issues"] for r in ok),
            "weak_keys": sum(r["counts"].get("weak_keys", 0) for r in ok),
        },
        "hosts": records,
    }


def make_private(path):
    """Create `path` for the owner only, or take the others' rights away.

    The files name accounts without a password and who may use sudo. Devices such
    as /dev/stdout are left alone.
    """
    fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
    try:
        if stat.S_ISREG(os.fstat(fd).st_mode):
            os.fchmod(fd, 0o600)
    finally:
        os.close(fd)


def write_plan(path, plan):
    make_private(path)
    with open(path, "w") as fh:
        json.dump(plan, fh, indent=2)
        fh.write("\n")


def load_plan(path):
    try:
        with open(path) as fh:
            plan = json.load(fh)
    except json.JSONDecodeError as e:
        raise ValueError("%s is not valid JSON: %s" % (path, e))
    if not isinstance(plan, dict) or plan.get("schema") != PLAN_SCHEMA:
        raise ValueError("not a %s file: %s" % (PLAN_SCHEMA, path))
    if not isinstance(plan.get("hosts"), list) or not all(
            isinstance(h, dict) and h.get("host") for h in plan["hosts"]):
        raise ValueError("%s is not a complete plan: no host list" % path)
    return plan


# ---------------------------------------------------------------------------
# Excel report
# ---------------------------------------------------------------------------

NAVY = "1F3864"
HIGH = "C00000"
MED = "ED7D31"
LOW = "FFC000"
GOOD = "70AD47"


def write_report(path, plan):
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from xlsx_safe import clean, guard, safe_sheet_name, sweep, verify

    wb = Workbook()
    used = set()

    def sheet(title):
        return wb.create_sheet(safe_sheet_name(title, used))

    def header(ws, cols):
        ws.append(cols)
        for c in ws[1]:
            c.font = Font(bold=True, color="FFFFFF")
            c.fill = PatternFill("solid", fgColor=NAVY)
            c.alignment = Alignment(vertical="top", wrap_text=True)
        ws.freeze_panes = "A2"

    def row(ws, values):
        ws.append([clean(v) for v in values])
        for c in ws[ws.max_row]:
            guard(c)

    def alarm(ws, color=HIGH):
        for c in ws[ws.max_row]:
            c.fill = PatternFill("solid", fgColor=color)
            c.font = Font(color="FFFFFF")

    # Hosts are named as in the host list: what a machine calls itself may be
    # empty, or the same on two machines.
    hosts = plan["hosts"]
    ok = [h for h in hosts if h["reachable"]]

    ws = wb.active
    ws.title = safe_sheet_name("Summary", used)
    header(ws, ["Host", "Reported name", "Distro", "Accounts", "Stale", "Issues",
                "Flagged accounts", "Weak keys", "State"])
    for h in sorted(ok, key=lambda x: (-x["counts"]["stale"], -x["counts"]["issues"])):
        n = h["counts"]
        row(ws, [h["host"], h["hostname"], h["facts"].get("distro", ""),
                 n["accounts"], n["stale"], n["issues"], n.get("flagged"),
                 n.get("weak_keys", 0),
                 "incomplete" if h.get("problems") else "complete"])
        if n["stale"]:
            ws.cell(ws.max_row, 5).fill = PatternFill("solid", fgColor=LOW)
        if h.get("problems"):
            ws.cell(ws.max_row, 9).fill = PatternFill("solid", fgColor=LOW)
    for h in hosts:
        if not h["reachable"]:
            row(ws, [h["host"], "", "", "", "", "", "", "", "failed"])
            alarm(ws)

    ws = sheet("Accounts")
    header(ws, ["Host", "User", "UID", "Shell", "Pw status", "Never expires",
                "Last login (days)", "Sudo", "Flags"])
    for h in ok:
        for a in h["accounts"]:
            ll = a["last_login"]
            ll_disp = ("never" if ll["never"] else
                       "unknown" if not ll["known"] else ll["days"])
            never_exp = "yes" if "password never expires" in a["flags"] else ""
            row(ws, [h["host"], a["name"], a["uid"], a["shell"],
                       a["pw_status"], never_exp, ll_disp,
                       "yes" if a["sudo_capable"] else "",
                       "; ".join(a["flags"])])
            if a["stale"]:
                ws.cell(ws.max_row, 2).fill = PatternFill("solid", fgColor=LOW)
            if "empty password" in a["flags"]:
                cell = ws.cell(ws.max_row, 5)
                cell.fill = PatternFill("solid", fgColor=HIGH)
                cell.font = Font(color="FFFFFF")

    ws = sheet("Stale Candidates")
    header(ws, ["Host", "User", "UID", "Last login (days)", "Action"])
    for h in ok:
        for c in h["candidates"]:
            row(ws, [h["host"], c["user"], c["uid"],
                       c["last_login_days"], c["action"]])
            ws.cell(ws.max_row, 2).fill = PatternFill("solid", fgColor=LOW)

    ws = sheet("Sudoers")
    header(ws, ["Host", "Source", "Entry", "NOPASSWD"])
    for h in ok:
        for s in h["sudoers"]:
            row(ws, [h["host"], s["source"], s["entry"],
                       "yes" if s["nopasswd"] else ""])
            if s["nopasswd"]:
                ws.cell(ws.max_row, 4).fill = PatternFill("solid", fgColor=MED)
                ws.cell(ws.max_row, 4).font = Font(color="FFFFFF")

    ws = sheet("SSH Keys")
    header(ws, ["Host", "User", "Key type", "Comment", "Weak"])
    for h in ok:
        for k in h["keys"]:
            row(ws, [h["host"], k["user"], k["type"], k["comment"],
                       "yes" if k["weak"] else ""])
            if k["weak"]:
                cell = ws.cell(ws.max_row, 5)
                cell.fill = PatternFill("solid", fgColor=HIGH)
                cell.font = Font(color="FFFFFF")

    ws = sheet("Issues")
    header(ws, ["Host", "Issue", "Detail"])
    for h in ok:
        for issue, detail, high in issue_rows(h["sudoers"], h["checks"]):
            row(ws, [h["host"], issue, detail])
            alarm(ws, HIGH if high else MED)

    ws = sheet("Errors")
    header(ws, ["Host", "Error"])
    for h in hosts:
        if not h["reachable"]:
            row(ws, [h["host"], h.get("error") or "unreachable"])
            alarm(ws)
        for p in h.get("problems") or []:
            row(ws, [h["host"], "incomplete: %s" % p])

    ws = sheet("About")
    s = plan["summary"]
    o = plan.get("options", {})
    about = [
        ("Tool", "linux-users %s" % __version__),
        ("Build", plan["generator"].get("build", BUILD)),
        ("Generated", plan["generated"]),
        ("Stale threshold (days)", o.get("stale_days", STALE_DAYS_DEFAULT)),
        ("Service account (protected)", o.get("service_user") or ""),
        ("Extra protected", ", ".join(o.get("protect", []))),
        ("Hosts total", s["hosts_total"]),
        ("Hosts reachable", s["hosts_reachable"]),
        ("Hosts read only in part", s.get("hosts_incomplete", "")),
        ("Accounts", s["accounts_total"]),
        ("Stale candidates", s["stale_candidates"]),
        ("Issues", s["issues"]),
        ("Weak keys", s["weak_keys"]),
        ("Note", "apply only locks/expires stale accounts and re-validates "
                 "last login first. It never deletes accounts, removes keys, "
                 "or edits sudoers. Protected: root, UID<1000, the service "
                 "account, and --protect names."),
    ]
    for k, v in about:
        row(ws, [k, v])
    ws.column_dimensions["A"].width = 26
    ws.column_dimensions["B"].width = 74

    for w in wb.worksheets:
        for col in "ABCDEFGHI":
            if w[col + "1"].value:
                w.column_dimensions[col].width = max(
                    w.column_dimensions[col].width or 0, 14)

    swept = sweep(wb)
    make_private(path)
    wb.save(path)
    bad = verify(path)
    if bad:
        raise RuntimeError("report has formula cells after sweep: %s" % bad)
    return swept


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def printable(msg):
    """Names and errors come from remote machines, so anything that could drive
    the terminal is shown as an escape instead."""
    return "".join(c if c.isprintable() or c == "\n"
                   else c.encode("unicode_escape").decode() for c in str(msg))


def say(msg):
    print(printable(msg).encode("utf-8", "backslashreplace").decode(),
          file=sys.stderr, flush=True)


def do_discover(hosts, cfg, args):
    protect = set(args.protect or [])
    say("linux-users %s [build %s]: discover, %d host(s), stale>%dd"
        % (__version__, BUILD, len(hosts), args.stale_days))
    records = []
    for res in run_fleet(hosts, DISCOVER_SCRIPT, cfg, workers=args.workers):
        rec = host_record(res, args.user, protect, args.stale_days)
        records.append(rec)
        if rec["reachable"]:
            say("  %-40s %3d accounts  %d stale  %d issues"
                % (res.host, rec["counts"]["accounts"],
                   rec["counts"]["stale"], rec["counts"]["issues"]))
            for p in rec["problems"]:
                say("    incomplete: %s" % p)
        else:
            say("  %-40s FAILED: %s" % (res.host, rec["error"]))
    records.sort(key=lambda r: (not r["reachable"], -r["counts"]["stale"]))
    plan = build_plan(records, args.stale_days, args.user, protect)
    write_plan(args.plan, plan)
    write_report(args.output, plan)
    s = plan["summary"]
    say("\nPlan:   %s" % args.plan)
    say("Report: %s" % args.output)
    say("Totals: %d accounts, %d stale candidates, %d issues, %d weak keys"
        % (s["accounts_total"], s["stale_candidates"], s["issues"],
           s["weak_keys"]))
    return plan


def _confirm(prompt, force):
    if force:
        return True
    try:
        return input(printable(prompt) + " [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def do_apply(plan, hosts, cfg, args):
    options = plan.get("options", {})
    protect = set(options.get("protect", [])) | set(args.protect or [])
    service_user = options.get("service_user") or args.user
    if args.user:
        protect.add(args.user)
    stale_days = args.stale_days or options.get("stale_days") or STALE_DAYS_DEFAULT
    say("linux-users %s [build %s]: apply (lock%s), stale>%dd"
        % (__version__, BUILD, ", expire" if args.expire else "", stale_days))
    by_label = {host_label(h): h for h in hosts}
    results = []
    try:
        for prec in plan["hosts"]:
            planned = {c["user"]: c.get("action") for c in prec.get("candidates", [])}
            if not prec.get("reachable") or not planned:
                continue
            entry = {"host": prec["host"], "reachable": None, "error": None,
                     "locked": [], "expired": [], "failed": [], "expire_failed": [],
                     "unknown": [], "already_locked": [], "declined": [],
                     "drifted": [], "skipped": sorted(planned),
                     "status": "interrupted"}
            results.append(entry)
            _apply_host(entry, by_label.get(prec["host"]), set(planned), cfg, args,
                        service_user, protect, stale_days,
                        lambda: _write_results(args.results, plan, results))
            # After every host, so that an interruption loses nothing.
            _write_results(args.results, plan, results)
    finally:
        _write_results(args.results, plan, results)
        say("Results: %s" % args.results)
        _summarize(results)
    return results


def _apply_host(entry, host, planned, cfg, args, service_user, protect, stale_days,
                save):
    """Re-validate one host, confirm, lock. Fills in `entry`."""
    label = entry["host"]
    if host is None:
        # -H is the boundary: never connect to a host only the plan names.
        entry.update(error="not in the -H host list", status="not_in_hosts")
        say("  %-40s skipped: not in the -H host list" % label)
        return
    host_protect = protect | ({host["user"]} if host.get("user") else set())
    # RE-VALIDATE: re-run discover, recompute live stale set
    res = run_one(host, DISCOVER_SCRIPT, cfg)
    rec = host_record(res, service_user, host_protect, stale_days)
    entry["reachable"] = rec["reachable"]
    if not rec["reachable"] or "END" not in split_sections(res.stdout):
        entry.update(error=rec["error"] or "the collection was cut off", status="error")
        say("  %-40s FAILED re-validation: %s" % (label, entry["error"]))
        return
    live = {c["user"]: c["action"] for c in rec["candidates"]}
    # extra safety: never act on a protected name even if it slipped through
    still = sorted(n for n in planned & set(live)
                   if not is_protected(n, _uid_of(rec, n), service_user, host_protect))
    entry["drifted"] = sorted(planned - set(live))   # logged in since discover, etc.
    entry["already_locked"] = [] if args.expire else [
        n for n in still if live[n] == "expire_account"]
    eligible = [n for n in still if n not in entry["already_locked"]]
    entry["skipped"] = entry["drifted"]
    # usermod -L locks the password only. A key in authorized_keys keeps
    # working unless the account is also expired, so never hide that.
    with_keys = [] if args.expire else sorted({k["user"] for k in rec["keys"]} & set(still))
    entry["ssh_keys_still_valid"] = [n for n in with_keys if n in entry["already_locked"]]
    if with_keys:
        say("  %s: SSH keys stay valid without --expire for: %s"
            % (label, ", ".join(with_keys)))
    if not eligible:
        say("  %-40s nothing to do (%d drifted, %d already locked)"
            % (label, len(entry["drifted"]), len(entry["already_locked"])))
        entry["status"] = "no_action"
        return
    name = "" if rec["hostname"] == host["target"] else " (calls itself %s)" % rec["hostname"]
    prompt = ("  Lock%s %d account(s) on %s%s: %s?"
              % ("/expire" if args.expire else "", len(eligible), label, name,
                 ", ".join(eligible)))
    entry["skipped"] = sorted(entry["drifted"] + eligible)
    if not _confirm(prompt, args.force):
        entry.update(declined=eligible, status="skipped")
        say("    skipped")
        return
    # Written before the change: if this run dies now, their state is not known.
    entry.update(unknown=eligible, skipped=entry["drifted"])
    save()
    out = run_one(host, build_lock_script(eligible, args.expire), cfg)
    locked, failed, expire_failed = _parse_lock(out)
    unknown = [n for n in eligible if n not in locked and n not in failed]
    entry.update(
        locked=locked, failed=failed, expire_failed=expire_failed, unknown=unknown,
        expired=[n for n in locked if n not in expire_failed] if args.expire else [],
        ssh_keys_still_valid=sorted(n for n in with_keys
                                    if n in locked + entry["already_locked"]),
        error=out.error,
        status=("error" if not out.ok or unknown
                else "partial" if failed or expire_failed else "applied"))
    say("    locked %d, failed %d, drifted %d"
        % (len(locked), len(failed), len(entry["drifted"])))
    if expire_failed:
        say("    ERROR: locked but NOT expired: %s" % ", ".join(expire_failed))
    if entry["status"] == "error":
        say("    ERROR: %s; state unknown for: %s"
            % (out.error or "incomplete output", ", ".join(unknown) or "none"))


def _uid_of(rec, name):
    for a in rec["accounts"]:
        if a["name"] == name:
            return a["uid"]
    return LOGIN_UID_MIN


def _parse_lock(res):
    # Parse whatever arrived even when the run failed: accounts reported before
    # a dropped connection really are locked.
    locked, failed, expire_failed = [], [], []
    for line in split_sections(res.stdout).get("LOCK", []):
        parts = line.rsplit("|", 2)
        if len(parts) == 3:
            name, lock, expire = parts
            (locked if lock == "ok" else failed).append(name)
            if expire.strip() == "fail":
                expire_failed.append(name)
    return locked, failed, expire_failed


def _write_results(path, plan, results):
    doc = {"schema": RESULT_SCHEMA, "schema_version": SCHEMA_VERSION,
           "generated": _now(),
           "generator": {"tool": "linux-users", "version": __version__, "build": BUILD},
           "plan": {"generated": plan.get("generated"),
                    "generator": plan.get("generator")},
           "hosts": results}
    make_private(path)
    with open(path, "w") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")


# Statuses that mean the plan was not carried out as asked.
FAILED = ("error", "partial", "interrupted")


def _summarize(results):
    locked = sum(len(r.get("locked", [])) for r in results)
    failed = sum(len(r["failed"]) + len(r["expire_failed"]) + len(r["unknown"])
                 for r in results)
    hosts = sum(1 for r in results if r["status"] in FAILED)
    skipped = sum(len(r.get("skipped", [])) for r in results)
    say("\nLocked: %d  failed or unknown: %d  skipped/drifted: %d  hosts with errors: %d"
        % (locked, failed, skipped, hosts))


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_cfg(args):
    cfg = SSHConfig(
        user=args.user, port=args.port, identity=args.identity,
        escalate=args.escalate, ask_ssh_pass=args.ask_ssh_pass,
        ssh_pass_env=args.ssh_pass_env, ask_sudo_pass=args.ask_sudo_pass,
        sudo_pass_same_as_ssh=args.sudo_pass_same_as_ssh,
        host_key_checking=args.host_key_checking, ssh_opts=args.ssh_opt,
        connect_timeout=args.connect_timeout, cmd_timeout=args.cmd_timeout)
    cfg.resolve_passwords()
    return cfg


def _positive(text):
    value = _int(text)
    if value is None or value < 1:
        raise argparse.ArgumentTypeError("%r is not a whole number above 0" % text)
    return value


def _add_conn_args(ap):
    ap.add_argument("-H", "--hosts", metavar="FILE", help="host list file")
    ap.add_argument("-u", "--user", help="default SSH user (also protected)")
    ap.add_argument("-p", "--port", help="default SSH port")
    ap.add_argument("-i", "--identity", help="SSH private key")
    ap.add_argument("--escalate", choices=("none", "sudo"), default="sudo")
    ap.add_argument("--ask-ssh-pass", action="store_true")
    ap.add_argument("--ssh-pass-env", metavar="VAR")
    ap.add_argument("--ask-sudo-pass", action="store_true")
    ap.add_argument("--sudo-pass-same-as-ssh", action="store_true")
    ap.add_argument("--ssh-opt", action="append", default=[], metavar="OPT")
    ap.add_argument("--host-key-checking", default="accept-new")
    ap.add_argument("--connect-timeout", type=int, default=10)
    ap.add_argument("--cmd-timeout", type=int, default=120)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--protect", action="append", default=[], metavar="NAME",
                    help="account name to never touch (repeatable)")


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="linux-users",
        description="Account and access lifecycle audit and remediation (RHEL 9).")
    ap.add_argument("--version", action="version",
                    version="linux-users %s (build %s)" % (__version__, BUILD))
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("discover", help="audit accounts, write plan + report")
    _add_conn_args(d)
    d.add_argument("--stale-days", type=_positive, default=STALE_DAYS_DEFAULT,
                   help="last-login age that makes an account stale (default 90)")
    d.add_argument("--plan", default="users_plan.json")
    d.add_argument("-o", "--output", default="users_report.xlsx")

    a = sub.add_parser("apply", help="lock/expire stale accounts from a plan")
    _add_conn_args(a)
    a.add_argument("--plan", required=True)
    a.add_argument("--stale-days", type=_positive,
                   help="another limit than the plan was made with; it only narrows "
                        "the planned accounts, never adds one")
    a.add_argument("--expire", action="store_true",
                   help="also set account expiry (chage -E), not just lock")
    a.add_argument("--results", default="users_results.json")
    a.add_argument("-y", "--force", action="store_true",
                   help="skip per-host confirmation")

    rp = sub.add_parser("report", help="re-render a plan to xlsx (no SSH)")
    rp.add_argument("--plan", required=True)
    rp.add_argument("-o", "--output", default="users_report.xlsx")

    args = ap.parse_args(argv)

    try:
        if args.cmd == "report":
            plan = load_plan(args.plan)
            try:
                write_report(args.output, plan)
            except (KeyError, TypeError, AttributeError) as e:
                raise ValueError("%s is not a complete plan: %r" % (args.plan, e))
            say("Report: %s" % args.output)
            return EXIT_OK

        plan = load_plan(args.plan) if args.cmd == "apply" else None
        hosts = parse_hosts(args.hosts) if args.hosts else []
        if not hosts:
            ap.error("no hosts: pass -H/--hosts FILE")
        cfg = build_cfg(args)
        if args.cmd == "discover":
            s = do_discover(hosts, cfg, args)["summary"]
            bad = s["hosts_failed"] or s["hosts_incomplete"]
        else:
            bad = any(r["status"] in FAILED for r in do_apply(plan, hosts, cfg, args))
    except (OSError, RuntimeError, ValueError) as e:
        say("error: %s" % e)
        return EXIT_USAGE
    except KeyboardInterrupt:
        say("\ninterrupted")
        return EXIT_INTERRUPTED
    return EXIT_INCOMPLETE if bad else EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
