#!/usr/bin/env python3
"""
Network Guardian (COMPLETED)
Memantau konfigurasi 7 perangkat jaringan secara paralel, auto-heal, catat CSV.
"""

import csv
import os
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import yaml
from netmiko import ConnectHandler

# Nama file konfigurasi dan playbook utama
PLAYBOOK = "deploy_golden.yaml"
DESIRED_FILE = "desired_state.yaml"
INVENTORY_FILE = "inventory.yaml"

# Header kolom untuk file log CSV
CSV_HEADERS = [
    "timestamp",
    "cycle",
    "device",
    "code",
    "item",
    "expected",
    "actual",
    "status",
    "action",
]


def load_policy(path=DESIRED_FILE):
    """Membaca aturan golden state dari file desired_state.yaml."""
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def load_devices(path=INVENTORY_FILE):
    """Mengambil daftar perangkat beserta parameter SSH dari inventory.yaml."""
    with open(path, "r", encoding="utf-8") as f:
        inv = yaml.safe_load(f)

    all_vars = inv.get("all", {}).get("vars", {})
    children = inv.get("all", {}).get("children", {})
    devices = []

    # Mapping grup inventory ke role perangkat
    role_map = {"routers": "router", "switches": "switch"}
    for group_name, role in role_map.items():
        group_data = children.get(group_name, {})
        group_vars = {**all_vars, **group_data.get("vars", {})}
        hosts = group_data.get("hosts", {}) or {}

        for host_name, host_vars in hosts.items():
            # Gabungkan variabel global, grup, dan spesifik host
            hvars = {**group_vars, **(host_vars or {})}
            netmiko_params = {
                "device_type": "cisco_ios",
                "host": hvars["ansible_host"],
                "username": hvars.get("ansible_user", "admin"),
                "password": hvars.get("ansible_password", "admin"),
                "secret": hvars.get("ansible_become_password", hvars.get("ansible_password", "admin")),
                "timeout": 10,
            }
            devices.append(
                {
                    "name": host_name,
                    "role": role,
                    "netmiko": netmiko_params,
                }
            )
    return devices


def check_hostname(conn, dev_name, xyz):
    """Cek GS-01: memastikan hostname perangkat sesuai format <nama>-<XYZ>."""
    expected = f"{dev_name}-{xyz}"
    # Ambil hostname dari prompt CLI dan bersihkan karakter '#' atau '>'
    prompt = conn.find_prompt().rstrip("#> ").strip()
    if prompt == expected:
        return ("GS-01", "hostname", expected, prompt, "COMPLIANT")
    return ("GS-01", "hostname", expected, f"renamed to {prompt}", "DRIFT")


def check_syslog(conn, syslog_ip):
    """Cek GS-02: memastikan konfigurasi logging host mengarah ke IP NAC."""
    expected = f"logging host {syslog_ip}"
    output = conn.send_command("show running-config | include logging host")
    if expected in output:
        return ("GS-02", "syslog", expected, "present", "COMPLIANT")
    return ("GS-02", "syslog", expected, "missing", "DRIFT")


def check_loopback(conn, lb_cfg):
    """Cek GS-03 (khusus router): cek status up, IP /32, dan deskripsi loopback."""
    lb_name = lb_cfg["name"]
    lb_ip = lb_cfg["ip"]
    lb_desc = lb_cfg["description"]
    expected = f"up + {lb_ip}/32 + {lb_desc}"

    sh_int = conn.send_command(f"show interfaces {lb_name}")
    if "Invalid input" in sh_int or not sh_int.strip():
        return ("GS-03", lb_name, expected, "missing", "DRIFT")

    # Pastikan interface tidak dalam kondisi shutdown
    if "administratively down" in sh_int.lower():
        return ("GS-03", lb_name, expected, "shutdown", "DRIFT")

    # Parsing alamat IP dari output show interfaces
    ip_match = re.search(r"Internet address is (\S+)", sh_int)
    actual_ip = ip_match.group(1) if ip_match else "no-ip"
    if actual_ip != f"{lb_ip}/32":
        return ("GS-03", lb_name, expected, f"ip {actual_ip}", "DRIFT")

    # Parsing deskripsi interface
    desc_match = re.search(r"Description:\s*(.+)", sh_int)
    actual_desc = desc_match.group(1).strip() if desc_match else "no-description"
    if actual_desc != lb_desc:
        return ("GS-03", lb_name, expected, f"description {actual_desc}", "DRIFT")

    return ("GS-03", lb_name, expected, "OK", "COMPLIANT")


def check_vlan(conn, vlan_cfg):
    """Cek GS-04 (khusus switch): memastikan critical VLAN aktif dan namanya sesuai."""
    vlan_id = str(vlan_cfg["id"])
    vlan_name = vlan_cfg["name"]
    item_label = f"VLAN {vlan_id}"

    output = conn.send_command("show vlan brief")
    # Cari baris VLAN ID yang berstatus active beserta namanya
    pattern = re.compile(rf"^{re.escape(vlan_id)}\s+(\S+)\s+active", re.MULTILINE)
    match = pattern.search(output)

    if not match:
        return ("GS-04", item_label, vlan_name, "missing", "DRIFT")

    actual_name = match.group(1).strip()
    if actual_name != vlan_name:
        return ("GS-04", item_label, vlan_name, f"renamed to {actual_name}", "DRIFT")

    return ("GS-04", item_label, vlan_name, actual_name, "COMPLIANT")


def poll_device(dev, policy):
    """Membuka satu sesi SSH ke perangkat dan menjalankan 3 pengecekan sesuai role."""
    name = dev["name"]
    role = dev["role"]
    xyz = str(policy["npm_xyz"])
    syslog_ip = policy["syslog_server"]

    try:
        with ConnectHandler(**dev["netmiko"]) as conn:
            conn.enable()
            checks = [
                check_hostname(conn, name, xyz),
                check_syslog(conn, syslog_ip),
            ]
            # Cek loopback untuk router, atau cek VLAN untuk switch
            if role == "router":
                checks.append(check_loopback(conn, policy["router_policy"]["loopback"]))
            else:
                checks.append(check_vlan(conn, policy["switch_policy"]["critical_vlan"]))
        return {"device": name, "reachable": True, "checks": checks, "error": None}
    except Exception as exc:
        # Tangkap error agar satu perangkat mati tidak menghentikan thread lainnya
        return {"device": name, "reachable": False, "checks": [], "error": str(exc)}


def poll_all(devices, policy):
    """Menjalankan polling ke semua perangkat secara paralel menggunakan thread."""
    with ThreadPoolExecutor(max_workers=len(devices)) as pool:
        futures = [pool.submit(poll_device, dev, policy) for dev in devices]
        return [f.result() for f in futures]


def run_ansible(hosts):
    limit_str = ",".join(sorted(hosts))
    cmd = [
        "ansible-playbook",
        "-i",
        INVENTORY_FILE,
        PLAYBOOK,
        "--limit",
        limit_str,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        stdout = proc.stdout or ""
        if "PLAY RECAP" in stdout:
            recap = "PLAY RECAP" + stdout.split("PLAY RECAP")[-1].strip()
        else:
            recap = (stdout + "\n" + (proc.stderr or "")).strip()
        return proc.returncode, recap

    except subprocess.TimeoutExpired:
        return 124, "TIMEOUT after 300s"


def init_csv(csv_file):
    """Membuat file CSV baru beserta header jika file belum tersedia."""
    if not os.path.exists(csv_file):
        with open(csv_file, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(CSV_HEADERS)


def append_report(report_file, text):
    with open(report_file, "a", encoding="utf-8") as f:
        f.write(text)


def main():
    """Loop utama guardian untuk memantau perangkat secara berkala dan mencatat ke CSV."""
    policy = load_policy()
    devices = load_devices()

    xyz = str(policy["npm_xyz"])
    poll_interval = int(policy["guardian"]["poll_interval"])
    max_heal_attempts = int(policy["guardian"]["max_heal_attempts"])
    csv_file = f"monitoring_log_{xyz}.csv"
    report_file = f"incident_report_{xyz}.md"
    init_csv(csv_file)

    dev_names = ", ".join(d["name"] for d in devices)
    print(f"[GUARDIAN-{xyz}] monitoring {dev_names} every {poll_interval}s")

    cycle = 0
    incident_open = False
    incident_id = 0
    incident_start = None
    attempts = 0
    escalated = False
    previous_drifts = set()

    try:
        while True:
            cycle += 1
            cycle_start = time.time()
            now_dt = datetime.now()
            now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")
            time_only = now_dt.strftime("%H:%M:%S")
            print(f"\n[{now_str}] === cycle {cycle} ===")

            # Polling semua perangkat secara bersamaan dan hitung durasinya
            results = poll_all(devices, policy)
            elapsed = time.time() - cycle_start

            drifted_records = []
            drifted_devices = set()
            any_unreachable = False

            for res in results:
                dev = res["device"]
                if not res["reachable"]:
                    any_unreachable = True
                    print(f"[UNREACHABLE] {dev}: {res['error']}")
                    continue

                for code, item, expected, actual, status in res["checks"]:
                    if status == "COMPLIANT":
                        print(f"[OK]    {dev:<5} {code} {item}")
                    else:
                        print(f"[DRIFT] {dev:<5} {code} {item}: expected {expected}, actual {actual}")
                        drifted_records.append((dev,code, item, actual))
                        drifted_devices.add(dev)

            print(f"polled {len(devices)} devices in {elapsed:.1f}s")

            # --- PART 2: DECISION & AUTO-HEAL ---
            drift_action = "NONE"
            if drifted_records:
                if not incident_open:
                    incident_open = True
                    incident_id += 1
                    incident_start = time.time()
                    attempts = 0
                    escalated = False

                    rows_md = "\n".join(
                        f"| {d} | {c} | {it} | {act} |"
                        for d, c, it, act in drifted_records)

                    append_report(
                        report_file, 
                        f"\n## Incident #{incident_id} detected {now_str}\n"
                        f"| Device | Code | Item | Actual |\n"
                        f"| :--- | :--- | :--- | :--- |\n"
                        f"{rows_md}\n",)

                for d, c, _, _ in drifted_records:
                    previous_drifts.add((d, c))

                if attempts < max_heal_attempts:
                    attempts += 1
                    limit_list = sorted(drifted_devices)
                    print(f"[AUTO-HEAL] attempt {attempts}/{max_heal_attempts}: {PLAYBOOK} --limit {','.join(limit_list)}")
                    rc, recap = run_ansible(limit_list)
                    print(recap)

                    append_report(
                        report_file,
                        f"\n### Remediation attempt {attempts}\n"
                        f"`--limit {','.join(limit_list)}` exit {rc}\n\n"
                        f"```text\n{recap}\n```\n",
                    )
                    drift_action = "TRIGGER_ANSIBLE"

                else:
                    print("[ESCALATE] auto-heal limit reached, waiting for a human")
                    if not escalated:
                        escalated = True
                        append_report(
                            report_file,
                            f"\n### Escalation ({now_str})\n"
                            f"Still drifting after {max_heal_attempts} remediation attempts.\n",
                        )
                    drift_action = "ESCALATE_HUMAN"

            elif incident_open and not any_unreachable:
                recover_sec = int(round(time.time() - incident_start))
                print(f"[RECOVERED] incident #{incident_id} closed, time to recover {recover_sec}s")
                append_report(
                    report_file,
                    f"\n### Verified recovered ({time_only})\n"
                    f"Time to recover: {recover_sec} s after {attempts}")
                incident_open = False
                drift_action = "VERIFIED_RECOVERED"

            # --- BUAT BARIS CSV ---
            csv_rows = []
            for res in results:
                dev = res["device"]
                if not res["reachable"]:
                    print(f"[UNREACHABLE] {dev}: {res['error']}")
                    csv_rows.append([now_str, cycle, dev, "CONN", "ssh", "reachable", "UNREACHABLE", "UNREACHABLE", "NONE"])
                    continue

                # Tampilkan status tiap pemeriksaan di terminal dan siapkan baris CSV
                for code, item, expected, actual, status in res["checks"]:
                    if status == "DRIFT":
                        row_action = drift_action
                    elif drift_action == "VERIFIED_RECOVERED" and (dev, code) in previous_drifts:
                        row_action = "VERIFIED_RECOVERED"
                    else:
                        row_action = "NONE"

                    csv_rows.append(
                        [now_str, cycle, dev, code, item, expected, actual, status, row_action]
                    )

            if drift_action == "VERIFIED_RECOVERED":
                previous_drifts.clear()

            # Simpan hasil satu siklus ke file log CSV
            with open(csv_file, "a", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerows(csv_rows)

            # Tunggu sisa waktu agar total durasi siklus tetap sesuai poll_interval
            sleep_time = max(0, poll_interval - (time.time() - cycle_start))
            time.sleep(sleep_time)
    except KeyboardInterrupt:
        print(f"\n[GUARDIAN-{xyz}] stopped by user.")


if __name__ == "__main__":
    main()