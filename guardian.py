import csv
import os
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import yaml
from netmiko import ConnectHandler

INVENTORY_FILE = "inventory.yaml"
DESIRED_FILE = "desired_state.yaml"
PLAYBOOK = "deploy_golden.yaml"  # Bisa di-override saat uji eskalasi Task 5


def load_yaml(path):
    with open(path, "r") as f:
        return yaml.safe_load(f)


def parse_inventory(inv_data):
    """Membaca inventory.yaml (format Ansible YAML atau list sederhana)."""
    devices = []

    def extract_group(group_name, group_dict, role_hint):
        hosts = group_dict.get("hosts", {}) if isinstance(group_dict, dict) else {}
        g_vars = group_dict.get("vars", {}) if isinstance(group_dict, dict) else {}
        all_vars = inv_data.get("all", {}).get("vars", {})

        for name, h_vars in (hosts or {}).items():
            h_vars = h_vars or {}
            merged = {**all_vars, **g_vars, **h_vars}
            host_ip = merged.get("ansible_host", name)
            username = merged.get("ansible_user", merged.get("username", "admin"))
            password = str(merged.get("ansible_password", merged.get("password", "")))
            secret = str(merged.get("ansible_become_password", merged.get("secret", password)))
            role = "router" if ("router" in group_name.lower() or "router" in role_hint) else "switch"
            devices.append({
                "name": name,
                "role": role,
                "netmiko": {
                    "device_type": "cisco_ios",
                    "host": host_ip,
                    "username": username,
                    "password": password,
                    "secret": secret,
                    "conn_timeout": 10,
                },
            })

    if "all" in inv_data and isinstance(inv_data["all"], dict):
        children = inv_data["all"].get("children", {})
        for g_name, g_data in (children or {}).items():
            extract_group(g_name, g_data, g_name.lower())
    elif "devices" in inv_data:
        for d in inv_data["devices"]:
            devices.append({
                "name": d["name"],
                "role": d.get("role", "router" if d["name"].upper().startswith("R") else "switch"),
                "netmiko": {
                    "device_type": d.get("device_type", "cisco_ios"),
                    "host": d["host"],
                    "username": d["username"],
                    "password": str(d["password"]),
                    "secret": str(d.get("secret", d["password"])),
                    "conn_timeout": 10,
                },
            })
    return devices


# --- 4 FUNGSI CHECK (GS-01 s.d. GS-04) ---
def check_hostname(name, prompt, xyz):
    expected = f"{name}-{xyz}"
    actual = prompt.strip().rstrip("#>")
    status = "COMPLIANT" if actual == expected else "DRIFT"
    return {
        "code": "GS-01",
        "item": "hostname",
        "expected": expected,
        "actual": actual,
        "status": status,
    }


def check_syslog(syslog_out, nac_ip):
    expected = f"logging host {nac_ip}"
    if nac_ip in syslog_out and "logging" in syslog_out:
        actual = "present"
        status = "COMPLIANT"
    else:
        actual = "missing"
        status = "DRIFT"
    return {
        "code": "GS-02",
        "item": "syslog",
        "expected": expected,
        "actual": actual,
        "status": status,
    }


def check_loopback(lo_out, lo_cfg):
    lo_name = lo_cfg["name"]
    lo_ip = lo_cfg["ip"]
    lo_desc = lo_cfg["description"]
    expected = f"up + {lo_ip} + {lo_desc}"

    if "Invalid input" in lo_out or not lo_out.strip():
        return {"code": "GS-03", "item": lo_name, "expected": expected, "actual": "missing", "status": "DRIFT"}

    is_down = "administratively down" in lo_out.lower() or "line protocol is down" in lo_out.lower()
    has_ip = lo_ip in lo_out
    has_desc = lo_desc in lo_out

    if is_down:
        actual, status = "shutdown", "DRIFT"
    elif not has_ip:
        actual, status = "ip_mismatch", "DRIFT"
    elif not has_desc:
        m = re.search(r"Description:\s*(.+)", lo_out)
        actual = f"desc={m.group(1).strip()}" if m else "desc_missing"
        status = "DRIFT"
    else:
        actual, status = "OK", "COMPLIANT"

    return {"code": "GS-03", "item": lo_name, "expected": expected, "actual": actual, "status": status}


def check_vlan(vlan_out, vlan_cfg):
    vid = str(vlan_cfg["id"])
    vname = vlan_cfg["name"]
    expected = f"VLAN {vid} ({vname})"
    m = re.search(rf"^{vid}\s+(\S+)", vlan_out, re.MULTILINE)
    if not m:
        actual, status = "missing", "DRIFT"
    else:
        found_name = m.group(1).strip()
        if found_name == vname:
            actual, status = found_name, "COMPLIANT"
        else:
            actual, status = f"renamed to {found_name}", "DRIFT"
    return {"code": "GS-04", "item": f"VLAN {vid}", "expected": expected, "actual": actual, "status": status}


def poll_device(dev, policy):
    name = dev["name"]
    xyz = str(policy["npm_xyz"])
    nac_ip = policy["syslog_server"]
    results = []

    try:
        with ConnectHandler(**dev["netmiko"]) as conn:
            prompt = conn.find_prompt()
            results.append({"device": name, **check_hostname(name, prompt, xyz)})

            syslog_out = conn.send_command("show running-config | include logging host")
            results.append({"device": name, **check_syslog(syslog_out, nac_ip)})

            if dev["role"] == "router":
                lo_cfg = policy["router_policy"]["loopback"]
                lo_out = conn.send_command(f"show interfaces {lo_cfg['name']}")
                results.append({"device": name, **check_loopback(lo_out, lo_cfg)})
            else:
                vlan_cfg = policy["switch_policy"]["critical_vlan"]
                vlan_out = conn.send_command(f"show vlan id {vlan_cfg['id']}")
                results.append({"device": name, **check_vlan(vlan_out, vlan_cfg)})
        return name, results, None
    except Exception as e:
        return name, None, str(e)


def poll_all(devices, policy, max_workers=7):
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        outputs = list(pool.map(lambda d: poll_device(d, policy), devices))
    elapsed = time.time() - t0
    return outputs, elapsed


# --- PART 2: AUTO-HEAL WITH ANSIBLE ---
def run_ansible(hosts):
    limit_str = ",".join(sorted(set(hosts)))
    cmd = [
        "ansible-playbook",
        "-i", INVENTORY_FILE,
        PLAYBOOK,
        "--limit", limit_str,
    ]
    print(f"[AUTO-HEAL] running: {PLAYBOOK} --limit {limit_str}")
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        recap = p.stdout.split("PLAY RECAP")[-1].strip() if "PLAY RECAP" in p.stdout else (p.stderr or p.stdout).strip()
        return p.returncode, recap, limit_str
    except subprocess.TimeoutExpired:
        return -1, "TIMEOUT after 300s", limit_str


def append_report(report_file, text):
    with open(report_file, "a") as f:
        f.write(text + "\n")


def init_csv(csv_file):
    if not os.path.exists(csv_file):
        with open(csv_file, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["timestamp", "cycle", "device", "code", "item", "expected", "actual", "status", "action"])


def main():
    policy = load_yaml(DESIRED_FILE)
    inv_data = load_yaml(INVENTORY_FILE)
    devices = parse_inventory(inv_data)

    xyz = str(policy["npm_xyz"])
    interval = int(policy["guardian"]["poll_interval"])
    max_attempts = int(policy["guardian"]["max_heal_attempts"])
    csv_file = f"monitoring_log_{xyz}.csv"
    report_file = f"incident_report_{xyz}.md"

    init_csv(csv_file)
    dev_names = ", ".join(d["name"] for d in devices)
    print(f"[GUARDIAN-{xyz}] monitoring {dev_names} every {interval}s (max heal: {max_attempts})")

    cycle = 0
    incident_open = False
    incident_id = 0
    incident_start = None
    heal_attempts = 0
    escalated_reported = False
    prev_drifted_keys = set()

    try:
        while True:
            cycle += 1
            now_dt = datetime.now()
            ts_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
            print(f"\n[{ts_str}] === cycle {cycle} ===")

            outputs, elapsed = poll_all(devices, policy, max_workers=7)

            all_checks = []
            drifted_rows = []
            unreachable_devs = []

            for dev_name, res, err in outputs:
                if err:
                    unreachable_devs.append(dev_name)
                    print(f"[UNREACHABLE] {dev_name}: {err}")
                    all_checks.append({
                        "device": dev_name, "code": "CONN", "item": "ssh",
                        "expected": "reachable", "actual": "UNREACHABLE",
                        "status": "UNREACHABLE", "action": "NONE",
                    })
                    continue

                for r in res:
                    r["action"] = "NONE"
                    all_checks.append(r)
                    if r["status"] == "COMPLIANT":
                        print(f"[OK]    {r['device']:<5} {r['code']} {r['item']}")
                    else:
                        print(f"[DRIFT] {r['device']:<5} {r['code']} {r['item']}: expected {r['expected']}, actual {r['actual']}")
                        drifted_rows.append(r)

            print(f"polled {len(devices)} devices in {elapsed:.1f}s")

            # --- LOGIKA KEPUTUSAN PART 2 ---
            if drifted_rows:
                drifted_devices = sorted(set(r["device"] for r in drifted_rows))
                prev_drifted_keys.update((r["device"], r["code"]) for r in drifted_rows)

                if not incident_open:
                    incident_open = True
                    incident_id += 1
                    incident_start = time.time()
                    heal_attempts = 0
                    escalated_reported = False

                    header = [
                        f"\n## Incident #{incident_id} detected {ts_str}",
                        "| Device | Code | Item | Actual |",
                        "| :--- | :--- | :--- | :--- |",
                    ]
                    for dr in drifted_rows:
                        header.append(f"| {dr['device']} | {dr['code']} | {dr['item']} | {dr['actual']} |")
                    append_report(report_file, "\n".join(header))

                if heal_attempts < max_attempts:
                    heal_attempts += 1
                    print(f"[AUTO-HEAL] attempt {heal_attempts}/{max_attempts}: {PLAYBOOK} --limit {','.join(drifted_devices)}")
                    rc, recap, limit_str = run_ansible(drifted_devices)
                    print(f"PLAY RECAP\n{recap}\n(exit code: {rc})")
                    append_report(
                        report_file,
                        f"\n### Remediation attempt {heal_attempts}\n`--limit {limit_str}` exit {rc}\n```\n{recap}\n```"
                    )
                    for dr in drifted_rows:
                        dr["action"] = "TRIGGER_ANSIBLE"
                else:
                    print("[ESCALATE] auto-heal limit reached, waiting for a human")
                    if not escalated_reported:
                        escalated_reported = True
                        append_report(
                            report_file,
                            f"\n### Escalation ({ts_str})\nStill drifting after {max_attempts} remediation attempts."
                        )
                    for dr in drifted_rows:
                        dr["action"] = "ESCALATE_HUMAN"

            elif incident_open and not unreachable_devs:
                ttr = round(time.time() - incident_start)
                print(f"[RECOVERED] incident #{incident_id} closed, time to recover {ttr}s")
                append_report(
                    report_file,
                    f"\n### Verified recovered ({now_dt.strftime('%H:%M:%S')})\nTime to recover: {ttr} s after {heal_attempts} attempt(s)."
                )
                for row in all_checks:
                    if (row["device"], row["code"]) in prev_drifted_keys:
                        row["action"] = "VERIFIED_RECOVERED"
                incident_open = False
                prev_drifted_keys.clear()

            # --- TULIS CSV ---
            with open(csv_file, "a", newline="") as f:
                writer = csv.writer(f)
                for r in all_checks:
                    writer.writerow([
                        ts_str, cycle, r["device"], r["code"],
                        r["item"], r["expected"], r["actual"], r["status"], r["action"]
                    ])

            time.sleep(interval)

    except KeyboardInterrupt:
        print("\n[GUARDIAN] Dihentikan oleh pengguna.")


if __name__ == "__main__":
    main()
