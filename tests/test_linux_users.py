import json
import os
import stat
import subprocess

import pytest

import linux_users as lu
from ssh_exec import Result

FIX = os.path.join(os.path.dirname(__file__), "fixtures")
SERVICE = "local.user"


def fixture(name):
    with open(os.path.join(FIX, name)) as fh:
        return fh.read()


def rec(name="discover_host.txt", service=SERVICE, protect=None, stale=90):
    return lu.host_record(Result("web01.hostname.loc", ok=True, stdout=fixture(name)),
                          service, set(protect or []), stale)


# --- parsers ----------------------------------------------------------------

def test_split_sections():
    sec = lu.split_sections(fixture("discover_host.txt"))
    assert set(sec) >= {"FACTS", "PASSWD", "SHADOW", "LASTLOG", "SUDOERS",
                        "GROUPS", "KEYS"}


def test_parse_passwd():
    sec = lu.split_sections(fixture("discover_host.txt"))
    p = lu.parse_passwd(sec["PASSWD"])
    assert p["bob"]["uid"] == 1002
    assert p["svc-nolog"]["shell"].endswith("nologin")


def test_parse_shadow_status_and_no_hash():
    sec = lu.split_sections(fixture("discover_host.txt"))
    sh = lu.parse_shadow(sec["SHADOW"])
    assert sh["eve"]["pw_status"] == "empty"
    assert sh["root"]["pw_status"] == "locked"
    assert sh["bob"]["pw_status"] == "set"
    assert sh["bob"]["max_days"] == 99999


def test_parse_lastlog_variants():
    sec = lu.split_sections(fixture("discover_host.txt"))
    ll = lu.parse_lastlog(sec["LASTLOG"])
    assert ll["carol"]["never"] is True
    assert ll["dave"]["known"] is False           # unknown -> excluded from stale
    assert ll["bob"]["days"] == 200


def test_parse_sudoers_nopasswd_flag():
    sec = lu.split_sections(fixture("discover_host.txt"))
    su = lu.parse_sudoers(sec["SUDOERS"])
    nopw = [s for s in su if s["nopasswd"]]
    assert nopw and "deploy" in nopw[0]["entry"]


def test_parse_keys_flags_weak():
    sec = lu.split_sections(fixture("discover_host.txt"))
    keys = lu.parse_keys(sec["KEYS"])
    weak = [k for k in keys if k["weak"]]
    assert len(weak) == 1 and weak[0]["type"] == "ssh-dss"


# --- protection / stale logic -----------------------------------------------

def test_is_protected():
    assert lu.is_protected("root", 0, "local.user", set())
    assert lu.is_protected("local.user", 1100, "local.user", set())
    assert lu.is_protected("svc", 900, "local.user", set())      # UID < 1000
    assert lu.is_protected("keepme", 1001, "local.user", {"keepme"})
    assert not lu.is_protected("bob", 1002, "local.user", set())


def test_stale_candidates_are_correct():
    r = rec()
    cands = {c["user"] for c in r["candidates"]}
    assert cands == {"bob", "eve", "olduser"}
    # protected / never / unknown / active are all excluded
    assert "local.user" not in cands       # service account
    assert "backdoor" not in cands     # uid 0
    assert "carol" not in cands        # never logged in
    assert "dave" not in cands         # unknown last login
    assert "alice" not in cands        # active (5 days)
    assert "svc-nolog" not in cands    # uid < 1000


def test_protect_flag_removes_candidate():
    r = rec(protect=["bob"])
    assert "bob" not in {c["user"] for c in r["candidates"]}


def test_stale_days_threshold():
    # raise threshold above 200 -> bob no longer stale, eve/olduser (>300) remain
    r = rec(stale=250)
    cands = {c["user"] for c in r["candidates"]}
    assert "bob" not in cands
    assert {"eve", "olduser"} <= cands


# --- fleet checks -----------------------------------------------------------

def test_fleet_checks_dup_uid0_and_empty():
    r = rec()
    ch = r["checks"]
    assert set(ch["duplicate_uid0"]) == {"root", "backdoor"}
    assert ch["empty_passwords"] == ["eve"]


def test_counts():
    r = rec()
    assert r["counts"]["stale"] == 3
    assert r["counts"]["weak_keys"] == 1


def test_unreachable_host():
    r = lu.host_record(Result("dead", ok=False, error="timeout"),
                       SERVICE, set(), 90)
    assert r["reachable"] is False and r["counts"]["accounts"] == 0


# --- apply reconciliation ---------------------------------------------------

def test_reconciliation_drops_reactivated_account():
    plan_cands = {"bob", "eve", "olduser"}
    live = rec(name="discover_host_bob_active.txt")
    live_stale = {c["user"] for c in live["candidates"]}
    eligible = plan_cands & live_stale
    assert eligible == {"eve", "olduser"}   # bob logged in since discover


def test_build_lock_script_lock_only():
    s = lu.build_lock_script(["bob", "eve"], expire=False)
    assert "usermod -L bob" in s and "usermod -L eve" in s
    assert "chage" not in s


def test_build_lock_script_with_expire():
    s = lu.build_lock_script(["bob"], expire=True)
    assert "usermod -L bob" in s and "chage -E 1 bob" in s


def test_build_lock_script_never_userdel():
    s = lu.build_lock_script(["bob", "eve", "olduser"], expire=True)
    assert "userdel" not in s


def test_build_lock_script_quotes_hostile_name():
    s = lu.build_lock_script(["a; rm -rf /"], expire=False)
    assert "'a; rm -rf /'" in s


def test_parse_lock():
    body = "===LOCK===\nbob|ok|ok\neve|ok|fail\nolduser|fail|-\n===END===\n"
    assert lu._parse_lock(Result("h", ok=True, stdout=body)) == (
        ["bob", "eve"], ["olduser"], ["eve"])


# --- plan / IO --------------------------------------------------------------

def test_build_plan_summary():
    recs = [rec(), lu.host_record(Result("dead", ok=False, error="x"),
                                  SERVICE, set(), 90)]
    plan = lu.build_plan(recs, 90, SERVICE, set())
    s = plan["summary"]
    assert s["hosts_total"] == 2 and s["hosts_reachable"] == 1
    assert s["stale_candidates"] == 3
    assert s["weak_keys"] == 1
    assert plan["schema"] == lu.PLAN_SCHEMA


def test_plan_roundtrip(tmp_path):
    plan = lu.build_plan([rec()], 90, SERVICE, set())
    p = tmp_path / "plan.json"
    lu.write_plan(str(p), plan)
    assert lu.load_plan(str(p))["summary"]["stale_candidates"] == 3


def test_load_plan_rejects_wrong_schema(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text(json.dumps({"schema": "nope"}))
    with pytest.raises(ValueError):
        lu.load_plan(str(p))


def test_plan_carries_no_password_hashes():
    # defensive: the whole plan JSON must never contain a shadow hash marker
    plan = lu.build_plan([rec()], 90, SERVICE, set())
    blob = json.dumps(plan)
    assert "$6$" not in blob and "$y$" not in blob


# --- report -----------------------------------------------------------------

def test_write_report_is_formula_clean(tmp_path):
    from xlsx_safe import verify
    recs = [rec(), lu.host_record(Result("dead", ok=False, error="x"),
                                  SERVICE, set(), 90)]
    plan = lu.build_plan(recs, 90, SERVICE, set())
    out = tmp_path / "r.xlsx"
    lu.write_report(str(out), plan)
    assert verify(str(out)) == {}
    from openpyxl import load_workbook
    names = load_workbook(str(out)).sheetnames
    for s in ("Summary", "Accounts", "Stale Candidates", "Sudoers", "SSH Keys",
              "Issues", "Errors", "About"):
        assert s in names


def test_report_neutralizes_formula_injection(tmp_path):
    from xlsx_safe import verify
    body = ("===FACTS===\nhostname=h\nnow_epoch=1\n===PASSWD===\n"
            "=cmd:x:1001:1001:x:/home/x:/bin/bash\n===SHADOW===\n"
            "=cmd|set|90|1\n===LASTLOG===\n=cmd|5\n===SUDOERS===\n"
            "===GROUPS===\n===KEYS===\n===END===\n")
    plan = lu.build_plan([lu.host_record(Result("h", ok=True, stdout=body),
                                         SERVICE, set(), 90)], 90, SERVICE, set())
    out = tmp_path / "r.xlsx"
    lu.write_report(str(out), plan)
    assert verify(str(out)) == {}


def test_discover_script_valid_bash():
    import subprocess
    r = subprocess.run(["bash", "-n"], input=lu.DISCOVER_SCRIPT, text=True,
                       capture_output=True)
    assert r.returncode == 0, r.stderr


# --- apply safety -----------------------------------------------------------

def _run_locally(script, tmp_path, **stubs):
    """Run a generated script with commands replaced by the given shell text."""
    d = tmp_path / "bin"
    d.mkdir(exist_ok=True)
    for tool, body in dict({"usermod": "exit 0", "chage": "exit 0"}, **stubs).items():
        (d / tool).write_text("#!/bin/bash\n" + body + "\n")
        (d / tool).chmod(0o755)
    env = dict(os.environ, PATH="%s:%s" % (d, os.environ["PATH"]))
    return subprocess.run(["bash"], input=script, text=True, env=env,
                          capture_output=True, cwd=str(tmp_path))


@pytest.mark.parametrize("name", ["$(touch pwned)", "`touch pwned`",
                                  "x\";touch pwned;\"", "%s"])
def test_lock_script_never_executes_a_name(tmp_path, name):
    out = _run_locally(lu.build_lock_script([name], expire=True), tmp_path)
    assert not (tmp_path / "pwned").exists()
    locked = lu._parse_lock(Result("h", ok=True, stdout=out.stdout))[0]
    assert locked == [name]


def test_unusual_name_is_flagged_not_a_candidate():
    body = fixture("discover_host.txt").replace("bob", "$(id)")
    r = lu.host_record(Result("h", ok=True, stdout=body), SERVICE, set(), 90)
    assert "$(id)" not in {c["user"] for c in r["candidates"]}
    acc = next(a for a in r["accounts"] if a["name"] == "$(id)")
    assert any("unusual" in f for f in acc["flags"])


@pytest.mark.parametrize("sep", ["\x0b", "\x0c", "\r", "\x1c", "\x85", "\u2028"])
def test_key_comment_cannot_forge_a_section(sep):
    forged = "alice|ssh-ed25519|x%s===LASTLOG===%salice|400" % (sep, sep)
    body = fixture("discover_host.txt").replace("===END===", forged + "\n===END===")
    r = lu.host_record(Result("h", ok=True, stdout=body), SERVICE, set(), 90)
    assert "alice" not in {c["user"] for c in r["candidates"]}


def test_session_login_user_is_protected():
    body = fixture("discover_host.txt").replace(
        "===PASSWD===", "login_user=bob\n===PASSWD===", 1)
    r = lu.host_record(Result("h", ok=True, stdout=body), SERVICE, set(), 90)
    assert "bob" not in {c["user"] for c in r["candidates"]}


def _apply(monkeypatch, tmp_path, label, hosts, user=None, lock=None, expire=False,
           force=True, stale_days=None):
    import argparse
    seen = []

    def fake(host, script, cfg):
        seen.append((host, script))
        if script == lu.DISCOVER_SCRIPT:
            return Result(label, ok=True, stdout=fixture("discover_host.txt"))
        return lock or Result(label, ok=True, stdout=(
            "===LOCK===\nbob|ok|-\neve|ok|-\nolduser|ok|-\n===END===\n"))
    monkeypatch.setattr(lu, "run_one", fake)
    r = lu.host_record(Result(label, ok=True, stdout=fixture("discover_host.txt")),
                       SERVICE, set(), 90)
    plan = lu.build_plan([r], 90, SERVICE, set())
    args = argparse.Namespace(protect=[], user=user, stale_days=stale_days, expire=expire,
                              force=force, results=str(tmp_path / "r.json"))
    return lu.do_apply(plan, hosts, None, args), seen


def test_apply_matches_host_written_with_user_and_port(monkeypatch, tmp_path):
    host = {"target": "web01", "user": "admin", "port": "2222"}
    res, seen = _apply(monkeypatch, tmp_path, "admin@web01:2222", [host])
    assert res[0]["status"] == "applied"
    assert all(h == host for h, _ in seen)


def test_apply_never_connects_outside_the_host_list(monkeypatch, tmp_path):
    other = {"target": "other", "user": None, "port": None}
    res, seen = _apply(monkeypatch, tmp_path, "web01", [other])
    assert seen == [] and res[0]["status"] == "not_in_hosts"


def test_apply_protects_current_and_per_host_user(monkeypatch, tmp_path):
    host = {"target": "web01", "user": "eve", "port": None}
    _, seen = _apply(monkeypatch, tmp_path, "eve@web01", [host], user="bob",
                     expire=True)
    lock = seen[-1][1]
    assert "olduser" in lock and "bob" not in lock and "eve" not in lock


def test_apply_reports_a_broken_lock_run(monkeypatch, tmp_path):
    host = {"target": "web01", "user": None, "port": None}
    broken = Result("web01", ok=False, error="connection reset",
                    stdout="===LOCK===\nbob|ok|-\n")
    res, _ = _apply(monkeypatch, tmp_path, "web01", [host], lock=broken)
    assert res[0]["status"] == "error"
    assert res[0]["locked"] == ["bob"]
    assert res[0]["unknown"] == ["eve"]
    assert res[0]["error"] == "connection reset"


def test_failed_lock_is_not_expired_and_failed_expire_is_reported(tmp_path):
    script = lu.build_lock_script(["a", "b"], expire=True)
    out = _run_locally(script, tmp_path, usermod='[ "$2" = b ]',
                       chage='echo "$3" >> expired; exit 1')
    assert lu._parse_lock(Result("h", ok=True, stdout=out.stdout)) == (["b"], ["a"], ["b"])
    assert (tmp_path / "expired").read_text() == "b\n"


def test_apply_leaves_locked_accounts_to_expire(monkeypatch, tmp_path):
    host = {"target": "web01", "user": None, "port": None}
    res, seen = _apply(monkeypatch, tmp_path, "web01", [host])
    assert res[0]["already_locked"] == ["olduser"] and "olduser" not in seen[-1][1]
    _, seen = _apply(monkeypatch, tmp_path, "web01", [host], expire=True)
    assert "chage -E 1 olduser" in seen[-1][1]


def test_apply_takes_a_longer_limit(monkeypatch, tmp_path):
    host = {"target": "web01", "user": None, "port": None}
    res, seen = _apply(monkeypatch, tmp_path, "web01", [host], stale_days=250)
    assert res[0]["drifted"] == ["bob"]
    assert "usermod -L eve" in seen[-1][1] and "bob" not in seen[-1][1]


def test_declined_and_drifted_are_both_recorded(monkeypatch, tmp_path):
    host = {"target": "web01", "user": None, "port": None}
    asked = []
    monkeypatch.setattr("builtins.input", lambda p: asked.append(p) or "n")
    res, _ = _apply(monkeypatch, tmp_path, "web01", [host], force=False, stale_days=250)
    assert (res[0]["declined"], res[0]["drifted"]) == (["eve"], ["bob"])
    # The address in the host list is what the command will be sent to.
    assert "on web01 (calls itself web01.hostname.loc)" in asked[0]


def test_interrupted_apply_keeps_its_results(monkeypatch, tmp_path):
    host = {"target": "web01", "user": None, "port": None}

    def stop(_):
        raise KeyboardInterrupt
    monkeypatch.setattr("builtins.input", stop)
    with pytest.raises(KeyboardInterrupt):
        _apply(monkeypatch, tmp_path, "web01", [host], force=False)
    doc = json.loads((tmp_path / "r.json").read_text())
    assert doc["hosts"][0]["status"] == "interrupted"


def test_expired_and_locked_account_needs_nothing():
    body = fixture("discover_host.txt").replace("olduser|locked|99999|18500",
                                                "olduser|locked|99999|18500|1")
    r = lu.host_record(Result("h", ok=True, stdout=body), SERVICE, set(), 90)
    assert "olduser" not in {c["user"] for c in r["candidates"]}


# --- collector --------------------------------------------------------------

def collect(tmp_path, passwd="", shadow="", group="", lastlog=""):
    for name, text in (("passwd", passwd), ("shadow", shadow), ("group", group)):
        (tmp_path / name).write_text(text)
    (tmp_path / "sudoers.d").mkdir(exist_ok=True)
    script = lu.DISCOVER_SCRIPT.replace("/etc/sudoers", str(tmp_path / "sudoers"))
    out = _run_locally(script, tmp_path, getent='cat "%s/$1"' % tmp_path,
                       lastlog="echo header; printf '%%s' '%s'" % lastlog, id=(
                           '[ "$1" = -u ] && echo 0 || echo me'))
    assert out.stderr == ""
    return lu.host_record(Result("h", ok=True, stdout=out.stdout), SERVICE, set(), 90)


def test_collector_reads_keys_of_every_account(tmp_path):
    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "authorized_keys").write_text(
        "# note\nssh-ed25519 AAAAC3x\n"
        'command="ssh-add x",no-pty ssh-rsa AAAAB3x two | words\r\n'
        "ssh-dss AAAAB3y last")                       # no newline at the end
    r = collect(tmp_path, passwd="postgres:x:26:26::%s:/bin/bash\n" % home)
    assert [(k["user"], k["type"], k["comment"]) for k in r["keys"]] == [
        ("postgres", "ssh-ed25519", ""), ("postgres", "ssh-rsa", "two | words"),
        ("postgres", "ssh-dss", "last")]
    assert "AAAA" not in json.dumps(r)


def test_collector_sudoers(tmp_path):
    (tmp_path / "sudoers").write_text(
        "Defaults env_reset\nDefaults:bob !authenticate\n# comment\n#1001 ALL=(ALL) \\\n"
        "  NOPASSWD:ALL\n@include more\n#includedir %s/sudoers.d\n" % tmp_path)
    (tmp_path / "more").write_text("%admins ALL=(ALL) ALL\n")
    (tmp_path / "sudoers.d").mkdir()
    (tmp_path / "sudoers.d" / "x").write_text("User_Alias OPS = carol, dave : DEV = erin\n"
                                              "OPS, !dave ALL=(ALL) ALL\n")
    (tmp_path / "sudoers.d" / "x.rpmsave").write_text("frank ALL=(ALL) ALL\n")
    users = ["alice:x:1001:1001", "bob:x:1002:50", "carol:x:1003:1003", "dave:x:1004:1004",
             "erin:x:1005:1005", "frank:x:1006:1006", "gina:x:1007:1007"]
    r = collect(tmp_path, passwd="".join("%s::/none:/bin/bash\n" % u for u in users),
                group="admins:x:50:gina\n", shadow="alice:x:1::::::\n")
    assert {a["name"] for a in r["accounts"] if a["sudo_capable"]} == {
        "alice", "bob", "carol", "gina"}
    assert "#1001 ALL=(ALL) NOPASSWD:ALL" in [s["entry"] for s in r["sudoers"]]
    assert r["counts"]["issues"] == 1        # !authenticate
    assert r["problems"] == []


def test_collector_says_what_it_could_not_read(tmp_path):
    r = collect(tmp_path, passwd="bob:x:1002:50::/none:/bin/bash\n")
    assert any("shadow is not readable" in p for p in r["problems"])
    assert r["accounts"][0]["flags"] == ["password state unknown"]
    cut = lu.host_record(Result("h", ok=True, stdout="===FACTS===\n"), SERVICE, set(), 90)
    assert "cut off" in cut["problems"][0]


def test_collector_shadow_and_lastlog(tmp_path):
    r = collect(tmp_path, passwd="bob:x:1002:50::/none:\n",
                shadow="bob:!$6$secret:100:0:90:7::200:\n",
                lastlog="bob  pts/0  10.0.0.1  Mon Jan  1 10:00:00 +0000 2024\n")
    a = r["accounts"][0]
    assert a["is_login"] and a["expired"] and a["pw_status"] == "locked"
    assert a["last_login"]["days"] > 300 and "secret" not in json.dumps(r)


def test_system_accounts_without_a_shell():
    assert not lu.is_login_shell("/sbin/shutdown") and not lu.is_login_shell("/sbin/halt")
    assert lu.is_login_shell("")


# --- command line -----------------------------------------------------------

def test_exit_codes_and_private_files(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "hosts").write_text("web01\n")
    body = fixture("discover_host.txt").replace("bob-old-key", "x\x1b[2J")
    answer = [Result("web01", ok=True, stdout=body)]
    monkeypatch.setattr(lu, "run_fleet", lambda *a, **k: answer)
    assert lu.main(["discover", "-H", "hosts"]) == 0
    for name in ("users_plan.json", "users_report.xlsx"):
        assert stat.S_IMODE(os.stat(name).st_mode) == 0o600
    monkeypatch.setattr(lu, "run_one", lambda *a: Result("web01", ok=False, error="x\x1b[2J"))
    assert lu.main(["apply", "-H", "hosts", "--plan", "users_plan.json", "-y"]) == 3
    assert "\x1b" not in capsys.readouterr().err
    answer[0] = Result("web01", ok=False, error="timeout")
    assert lu.main(["discover", "-H", "hosts"]) == 3
    assert lu.main(["discover", "-H", "missing"]) == 2
    assert lu.main(["report", "--plan", "missing"]) == 2
    (tmp_path / "odd.json").write_text(json.dumps({"schema": lu.PLAN_SCHEMA}))
    assert lu.main(["report", "--plan", "odd.json"]) == 2
    with pytest.raises(SystemExit):
        lu.main(["discover", "-H", "hosts", "--stale-days", "-1"])


def test_host_list_ipv6_and_refused_names(tmp_path):
    import ssh_exec
    p = tmp_path / "h"
    p.write_text("[fd00::1]:2222\nroot@fd00::2\nweb:22 # note\n-oProxyCommand=x\n")
    hosts = ssh_exec.parse_hosts(str(p))
    assert [(h["target"], h["user"], h["port"]) for h in hosts[:3]] == [
        ("fd00::1", None, "2222"), ("fd00::2", "root", None), ("web", None, "22")]
    assert ssh_exec.host_label(hosts[0]) == "[fd00::1]:2222"
    res = ssh_exec.run_one(hosts[3], "true", ssh_exec.SSHConfig(user="u"))
    assert not res.ok and "refused" in res.error


def test_caller_ssh_options_come_first():
    import ssh_exec
    cmd = ssh_exec._base_cmd({"target": "h"}, ssh_exec.SSHConfig(
        ssh_opts=["ConnectTimeout=30"]))
    assert cmd[1:3] == ["-o", "ConnectTimeout=30"]


def test_verify_sees_formulas_with_attributes(tmp_path):
    import zipfile
    import xlsx_safe
    p = tmp_path / "f.xlsx"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("xl/worksheets/sheet1.xml", '<c><f t="array" ref="A1">1</f></c>')
    assert xlsx_safe.verify(str(p)) == {"xl/worksheets/sheet1.xml": 1}
