# -*- coding: utf-8 -*-
"""ELab: isolated Docker lab (port scan + limited SSH password attempts).

Safety design:
- compose network is internal: true; no published ports; no host network.
- attacker only targets the victim service's internal IP, resolved inside the lab.
- nmap only scans the victim's ports 1-1024 and 2222 (TCP connect).
- hydra uses one fake username and a 4-entry fake wordlist, single thread.
- no DoS/DDoS; no external IPs; no host mounts except the lab captures/wordlists.
This script performs only the local lab described in the approved NIDS plan.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

LAB = Path(r"F:\project\安全通论\end\05_NIDS\lab")
EVID = LAB / "evidence"
CAP = LAB / "captures"
EVID.mkdir(parents=True, exist_ok=True)
CAP.mkdir(parents=True, exist_ok=True)
PROJECT = "nids-elab"
BASE = ["docker", "compose", "-f", str(LAB / "docker-compose.yml"), "-p", PROJECT]
COMMANDS = []


def now():
    return datetime.now(timezone.utc).isoformat()


def run(args, timeout=120, check=False):
    COMMANDS.append({"time": now(), "args": [str(a) for a in args]})
    p = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"command failed ({p.returncode}): {args}\n{p.stdout}\n{p.stderr}")
    return p


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()


def start_capture(tag, victim_ip):
    cmd = (
        f"nohup tcpdump -i eth0 -nn -s 0 -w /captures/{tag}.pcap host {victim_ip} "
        f">/captures/{tag}_tcpdump.log 2>&1 & echo $! > /tmp/{tag}.pid"
    )
    p = run(["docker", "exec", "-d", "nids-elab-attacker", "sh", "-c", cmd], timeout=30)
    # -d returns immediately; the background redirection is inside the container
    return p


def stop_capture(tag):
    cmd = f"p=$(cat /tmp/{tag}.pid); kill -INT \"$p\" 2>/dev/null || true; sleep 2; pgrep -a tcpdump || true"
    return run(["docker", "exec", "-i", "nids-elab-attacker", "sh", "-c", cmd], timeout=30)


def main():
    started = now()
    manifest = {
        "started_utc": started,
        "project": PROJECT,
        "network": "internal-only labnet; no published ports; no host network",
        "safety": "isolated Docker network; target is the lab victim service only; no DoS/DDoS; no external targets",
    }
    # ---- prechecks ----
    manifest["docker_version"] = run(["docker", "version", "--format", "{{.Server.Version}}"], timeout=30).stdout.strip()
    manifest["compose_version"] = run(["docker", "compose", "version"], timeout=30).stdout.strip()
    manifest["compose_config_check"] = run(BASE + ["config", "--quiet"], timeout=30).returncode
    # ---- build/start ----
    p = run(BASE + ["up", "-d"], timeout=300, check=True)
    (EVID / "compose_up_stdout.txt").write_text(p.stdout + p.stderr, encoding="utf-8")
    # wait for sshd inside victim
    ready = False
    for _ in range(90):
        q = run(["docker", "exec", "-i", "nids-elab-victim", "sh", "-c", "pgrep -f sshd.pam >/dev/null 2>&1"], timeout=20)
        if q.returncode == 0:
            ready = True
            break
        time.sleep(2)
    manifest["victim_sshd_ready"] = ready
    if not ready:
        raise RuntimeError("victim sshd did not become ready within 180s")
    # resolve only the service name inside the lab
    q = run(["docker", "exec", "-i", "nids-elab-attacker", "getent", "ahostsv4", "victim"], timeout=20)
    if q.returncode != 0 or not q.stdout.strip():
        q = run(["docker", "exec", "-i", "nids-elab-attacker", "getent", "hosts", "victim"], timeout=20)
    ip_line = q.stdout.strip().splitlines()[0] if q.stdout.strip() else ""
    victim_ip = ip_line.split()[0] if ip_line else ""
    if not re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", victim_ip):
        raise RuntimeError(f"could not resolve internal victim IP safely: {q.stdout!r} {q.stderr!r}")
    manifest["victim_ip_internal"] = victim_ip
    # record route / published ports (evidence of isolated topology)
    route = run(["docker", "exec", "-i", "nids-elab-attacker", "ip", "route"], timeout=20)
    (EVID / "attacker_routes.txt").write_text(route.stdout + route.stderr, encoding="utf-8")
    ps = run(["docker", "ps", "-a", "--filter", "name=nids-elab", "--format",
              "{{.Names}} | {{.Status}} | {{.Ports}}"], timeout=30)
    (EVID / "compose_ps.txt").write_text(ps.stdout + ps.stderr, encoding="utf-8")
    # ---- scan capture + nmap ----
    start_capture("scan", victim_ip)
    time.sleep(2)
    nmap_args = ["-sT", "-Pn", "-n", "-p", "1-1024,2222", "--max-retries", "1", "--host-timeout", "45s", victim_ip]
    nmap = run(["docker", "exec", "-i", "nids-elab-attacker", "nmap"] + nmap_args, timeout=120)
    (EVID / "nmap_stdout.txt").write_text(nmap.stdout + nmap.stderr, encoding="utf-8")
    time.sleep(2)
    stop_capture("scan")
    # ---- ssh brute-force capture + hydra ----
    start_capture("ssh", victim_ip)
    time.sleep(2)
    hydra_args = ["-l", "labuser", "-P", "/wordlists/lab-small.txt", "-t", "1", "-W", "2", "-f",
                  "-s", "2222", f"ssh://{victim_ip}"]
    hydra = run(["docker", "exec", "-i", "nids-elab-attacker", "hydra"] + hydra_args, timeout=180)
    (EVID / "hydra_stdout.txt").write_text(hydra.stdout + hydra.stderr, encoding="utf-8")
    time.sleep(2)
    stop_capture("ssh")
    # ---- logs / summaries ----
    for name in ["victim", "attacker"]:
        q = run(["docker", "logs", "--timestamps", f"nids-elab-{name}"], timeout=60)
        (EVID / f"{name}_docker_logs.txt").write_text(q.stdout + q.stderr, encoding="utf-8")
    # LinuxServer OpenSSH auth log (stderr captured by s6 into /config/logs/openssh/current)
    q = run(["docker", "exec", "nids-elab-victim", "sh", "-c",
             "cat /config/logs/openssh/current 2>/dev/null || true"], timeout=30)
    (EVID / "victim_ssh_auth_log.txt").write_text(q.stdout + q.stderr, encoding="utf-8")
    manifest["victim_ssh_auth_log"] = str(EVID / "victim_ssh_auth_log.txt")
    for tag in ["scan", "ssh"]:
        q = run(["docker", "exec", "-i", "nids-elab-attacker", "sh", "-c",
                        f"tcpdump -nn -r /captures/{tag}.pcap 2>/dev/null | head -n 300"], timeout=60)
        (EVID / f"{tag}_pcap_head.txt").write_text(q.stdout + q.stderr, encoding="utf-8")
        q2 = run(["docker", "exec", "-i", "nids-elab-attacker", "sh", "-c",
                         f"tcpdump -nn -r /captures/{tag}.pcap 2>/dev/null | wc -l"], timeout=60)
        manifest[f"{tag}_pcap_packet_records"] = q2.stdout.strip()
    pcs = []
    for tag in ["scan", "ssh"]:
        fp = CAP / f"{tag}.pcap"
        pcs.append({"file": str(fp), "size_bytes": fp.stat().st_size if fp.exists() else None,
                    "sha256": sha(fp) if fp.exists() else None})
    manifest["pcaps"] = pcs
    manifest["nmap_command"] = " ".join(nmap_args)
    manifest["hydra_command"] = " ".join(hydra_args)
    manifest["victim_image"] = "linuxserver/openssh-server:latest"
    manifest["attacker_image_build"] = "debian:bookworm-slim + nmap + hydra + tcpdump"
    manifest["nmap_returncode"] = nmap.returncode
    manifest["hydra_returncode"] = hydra.returncode
    # final ps before down
    ps2 = run(["docker", "ps", "-a", "--filter", "name=nids-elab", "--format",
               "{{.Names}} | {{.Status}} | {{.Ports}}"], timeout=30)
    (EVID / "compose_ps_final.txt").write_text(ps2.stdout + ps2.stderr, encoding="utf-8")
    manifest["ended_utc"] = now()
    manifest["commands"] = COMMANDS
    (LAB / "ELab_manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    (EVID / "commands.log").write_text("\n".join(" ".join(c["args"]) for c in COMMANDS), encoding="utf-8")
    # stop our own lab only; no -v (no container volume deletion)
    down = run(BASE + ["down"], timeout=120)
    (EVID / "compose_down_stdout.txt").write_text(down.stdout + down.stderr, encoding="utf-8")
    print(json.dumps({k: manifest[k] for k in ["started_utc", "victim_sshd_ready", "victim_ip_internal",
                                               "nmap_returncode", "hydra_returncode", "pcaps"]},
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
