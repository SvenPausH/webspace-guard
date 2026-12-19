"""Git als Sicherung und Freigabe-Basis.

Pro Webspace:
  data/sites/<id>/files     Arbeitskopie = aktueller Stand des Webspace
  data/sites/<id>/repo.git  Git-Verzeichnis; HEAD = zuletzt bestätigter Stand
"""
import json
import shutil
import subprocess
from pathlib import Path

from .db import DATA_DIR


class Repo:
    def __init__(self, site_id: int):
        self.base = DATA_DIR / "sites" / str(site_id)
        self.work = self.base / "files"
        self.gitdir = self.base / "repo.git"
        self.state_file = self.base / "remote_state.json"

    def git(self, *args, check=True, binary=False, input=None) -> str | bytes:
        cmd = ["git", f"--git-dir={self.gitdir}", f"--work-tree={self.work}",
               "-c", "core.quotepath=off", "-c", "user.name=Webspace Guard",
               "-c", "user.email=guard@localhost", *args]
        r = subprocess.run(cmd, capture_output=True, input=input)
        if check and r.returncode != 0:
            raise RuntimeError(f"git {' '.join(args)}: {r.stderr.decode(errors='replace')}")
        return r.stdout if binary else r.stdout.decode("utf-8", errors="replace")

    def ensure(self):
        self.work.mkdir(parents=True, exist_ok=True)
        if not self.gitdir.exists():
            subprocess.run(["git", "init", "-q", "--bare", str(self.gitdir)], check=True)
            self.git("config", "core.bare", "false")
            self.git("config", "core.autocrlf", "false")
            self.git("config", "core.fileMode", "false")
        (self.gitdir / "info").mkdir(exist_ok=True)
        (self.gitdir / "info" / "exclude").write_text("*.wsg-part\n/.rsync-partial/\n")

    def has_baseline(self) -> bool:
        return self.git("rev-parse", "--verify", "-q", "HEAD", check=False).strip() != ""

    # ---------- Remote-Zustand (Größe/Zeit) für die Schnellprüfung ----------

    def load_state(self) -> dict:
        if self.state_file.exists():
            return {k: tuple(v) for k, v in json.loads(self.state_file.read_text()).items()}
        return {}

    def save_state(self, state: dict):
        self.state_file.write_text(json.dumps(state))

    # ---------- Änderungen ----------

    def pending(self) -> list[dict]:
        """Unbestätigte Änderungen gegenüber dem letzten bestätigten Stand."""
        if not self.has_baseline():
            return []
        out = self.git("status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames")
        items = []
        for entry in out.split("\0"):
            if not entry:
                continue
            code, path = entry[:2], entry[3:]
            if code == "??" or "A" in code:
                kind = "neu"
            elif "D" in code:
                kind = "gelöscht"
            else:
                kind = "geändert"
            items.append({"path": path, "kind": kind})
        items.sort(key=lambda i: i["path"])
        return items

    def commit(self, message: str, paths: list[str] | None = None):
        if paths:
            for i in range(0, len(paths), 200):
                self.git("add", "-A", "--", *paths[i:i + 200])
            # Im Index liegen nur die eben hinzugefügten Pfade
            self.git("commit", "-q", "-m", message)
        else:
            self.git("add", "-A")
            self.git("commit", "-q", "--allow-empty", "-m", message)

    def baseline_content(self, path: str) -> bytes | None:
        r = subprocess.run(["git", f"--git-dir={self.gitdir}", "show", f"HEAD:{path}"], capture_output=True)
        return r.stdout if r.returncode == 0 else None

    def diff(self, path: str, kind: str, max_bytes: int = 200_000) -> str:
        if kind == "neu":
            f = self.work / path
            data = f.read_bytes()[:max_bytes] if f.exists() else b""
            if b"\0" in data[:8000]:
                return f"(Binärdatei, {f.stat().st_size} Bytes)"
            return data.decode("utf-8", errors="replace")
        out = self.git("diff", "--no-color", "HEAD", "--", path)
        if "Binary files" in out[:500]:
            return "(Binärdatei geändert)"
        return out[:max_bytes]

    def history(self, limit=20) -> list[dict]:
        if not self.has_baseline():
            return []
        out = self.git("log", f"-{limit}", "--date=format:%d.%m.%Y %H:%M", "--pretty=%h%x09%ad%x09%s")
        res = []
        for line in out.splitlines():
            h, d, s = line.split("\t", 2)
            res.append({"hash": h, "date": d, "subject": s})
        return res

    def size_mb(self) -> float:
        total = sum(f.stat().st_size for f in self.base.rglob("*") if f.is_file())
        return round(total / 1024 / 1024, 1)

    def archive(self, target: Path, rev: str = "HEAD"):
        """ZIP des bestätigten Stands (für Komplett-Wiederherstellung von Hand)."""
        self.git("archive", "--format=zip", "-o", str(target), rev)

    def remove(self):
        shutil.rmtree(self.base, ignore_errors=True)
