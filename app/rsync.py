"""Schnelle Spiegelung per rsync über SSH (Protokoll "ssh").

rsync vergleicht Größe und Zeit (Schnellprüfung) bzw. Prüfsummen auf dem Server
(Vollprüfung, -c) und überträgt nur Unterschiede, komprimiert.
"""
import logging
import os
import re
import shlex
import subprocess
from pathlib import Path

from .db import DATA_DIR

log = logging.getLogger("rsync")

# rsync-Exitcodes, bei denen das Ergebnis trotzdem brauchbar ist
RC_PARTIAL = {23, 24}  # einzelne Dateien nicht lesbar / während des Laufs verschwunden

_PROGRESS_RX = re.compile(r"^([\d.,]+)\s+(\d+)%")
_TOCHK_RX = re.compile(r"to-chk=(\d+)/(\d+)")


def to_rsync_patterns(patterns: list[str]) -> list[str]:
    """Übersetzt die Ausschlussregeln von Webspace Guard in rsync-Muster.

    Bei uns passt "*" in Pfadmustern auch über "/" hinweg (fnmatch), bei rsync
    nur "**". Muster ohne "/" gelten in beiden Fällen für Namen in jeder Tiefe.
    """
    out = []
    for p in patterns:
        is_dir = p.endswith("/")
        core = p.rstrip("/")
        if "/" in core or is_dir:
            core = re.sub(r"(?<!\*)\*(?!\*)", "**", core)
            out.append("/" + core + ("/" if is_dir else ""))
        else:
            out.append(core)
    return out


def remote_root(site: dict) -> str:
    root = (site.get("remote_root") or "").strip()
    if root in ("", "/", "."):
        raise RuntimeError("Für SSH bitte den Webspace-Ordner angeben (z. B. „htdocs“ oder einen absoluten Pfad), "
                           "nicht das Wurzelverzeichnis des Servers.")
    return root.rstrip("/") + "/"


def ssh_command(site: dict) -> list[str]:
    known = DATA_DIR / "known_hosts_ssh"
    known.touch(exist_ok=True)
    return ["ssh", "-p", str(int(site.get("port") or 22)),
            "-o", f"UserKnownHostsFile={known}",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "PreferredAuthentications=password,keyboard-interactive",
            "-o", "PubkeyAuthentication=no",
            "-o", "ConnectTimeout=30",
            "-o", "ServerAliveInterval=30"]


def pull(site: dict, password: str, target: Path, patterns: list[str], checksum: bool,
         progress: dict | None = None) -> tuple[int, str]:
    """Spiegelt den Webspace nach target. Liefert (Anzahl übertragener Dateien, Warnung)."""
    target.mkdir(parents=True, exist_ok=True)
    src = f"{site['username']}@{site['host']}:{remote_root(site)}"
    cmd = ["sshpass", "-e", "rsync",
           "-rtz",                    # rekursiv, Zeiten, komprimiert (keine Links, Rechte, Besitzer)
           "--delete",                # auf dem Server gelöschte Dateien lokal entfernen
           "--partial-dir=.rsync-partial",
           "--no-inc-recursive", "--info=progress2,name1", "--out-format=>%n",
           "-s",                      # Pfade sicher übergeben (Leerzeichen etc.)
           "--timeout=300",
           "-e", shlex.join(ssh_command(site))]
    if checksum:
        cmd.append("-c")
    for p in to_rsync_patterns(patterns) + ["/.rsync-partial/"]:
        cmd += ["--exclude", p]
    cmd += [src, str(target) + "/"]

    env = dict(os.environ, SSHPASS=password, LC_ALL="C")
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    transferred = 0
    buf = b""
    assert proc.stdout
    while True:
        chunk = proc.stdout.read1(65536) if hasattr(proc.stdout, "read1") else proc.stdout.read(4096)
        if not chunk:
            break
        buf += chunk
        parts = re.split(rb"[\r\n]", buf)
        buf = parts.pop()
        for raw in parts:
            line = raw.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            if line.startswith(">"):
                name = line[1:]
                if not name.endswith("/"):
                    transferred += 1
                    if progress is not None:
                        progress["current"] = name
                        progress["done"] = transferred
                continue
            m = _PROGRESS_RX.match(line)
            if m and progress is not None:
                progress["percent"] = int(m.group(2))
                progress["bytes"] = int(m.group(1).replace(",", "").replace(".", ""))
                t = _TOCHK_RX.search(line)
                if t:
                    progress["total"] = int(t.group(2))
                    progress["checked"] = int(t.group(2)) - int(t.group(1))
    stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
    rc = proc.wait()
    warn = ""
    if rc in RC_PARTIAL:
        warn = f"rsync meldete einzelne Probleme (Code {rc}): " + _short(stderr)
        log.warning("%s: %s", site["name"], warn)
    elif rc != 0:
        if rc == 5 or "Permission denied" in stderr:
            raise RuntimeError("SSH-Anmeldung fehlgeschlagen (Benutzer/Passwort prüfen).")
        if "REMOTE HOST IDENTIFICATION HAS CHANGED" in stderr:
            raise RuntimeError("Der SSH-Schlüssel des Servers hat sich geändert! Bei geplanter Änderung "
                               f"den Eintrag in {DATA_DIR / 'known_hosts_ssh'} löschen.")
        raise RuntimeError(f"rsync fehlgeschlagen (Code {rc}): " + _short(stderr))
    return transferred, warn


def _short(text: str, n=400) -> str:
    lines = [l for l in text.strip().splitlines() if l.strip()]
    return " | ".join(lines[-4:])[:n]
