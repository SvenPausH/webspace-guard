"""Zugriff auf den Webspace per FTP, FTPS (explizit) oder SFTP."""
import ftplib
import fnmatch
import posixpath
import stat
from pathlib import Path

import paramiko

from .db import DATA_DIR

TIMEOUT = 60


def parse_excludes(text: str) -> list[str]:
    out = []
    for line in (text or "").splitlines():
        line = line.strip().lstrip("/")
        if line and not line.startswith("#"):
            out.append(line)
    return out


def is_excluded(rel: str, is_dir: bool, patterns: list[str]) -> bool:
    """rel ist relativ zum Webspace-Wurzelordner, ohne führenden Slash.

    Regeln:
      "cache/"      -> Ordner cache (und alles darunter) im Wurzelordner
      "*/cache/"    -> Ordner namens cache in beliebiger Tiefe
      "*.log"       -> ohne "/" im Muster: passt auf den Dateinamen überall
      "images/*.zip"-> Muster mit "/": passt auf den ganzen relativen Pfad
    """
    name = rel.rsplit("/", 1)[-1]
    for p in patterns:
        if p.endswith("/"):
            d = p.rstrip("/")
            if is_dir and fnmatch.fnmatchcase(rel, d):
                return True
            # Datei unterhalb eines ausgeschlossenen Ordners
            parts = rel.split("/")
            for i in range(1, len(parts)):
                if fnmatch.fnmatchcase("/".join(parts[:i]), d):
                    return True
        elif "/" in p:
            if fnmatch.fnmatchcase(rel, p):
                return True
        elif fnmatch.fnmatchcase(name, p):
            return True
    return False


class RemoteError(Exception):
    pass


class Remote:
    def __init__(self, site: dict, password: str):
        self.site = site
        self.password = password
        raw = site["remote_root"].strip()
        if site["protocol"] == "ssh" and raw and not raw.startswith("/"):
            self.root = raw.rstrip("/")  # relativ zum Home-Verzeichnis des SSH-Benutzers
        else:
            self.root = "/" + raw.strip("/") if raw.strip("/ ") else "/"

    def _abs(self, rel: str) -> str:
        return posixpath.join(self.root, rel)

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *a):
        try:
            self.close()
        except Exception:
            pass

    # Implementiert in Unterklassen
    def connect(self): ...
    def close(self): ...
    def listdir(self, abs_path: str) -> list[tuple[str, bool, int, str]]: ...
    def download(self, rel: str, local: Path): ...
    def upload(self, local: Path, rel: str): ...
    def delete(self, rel: str): ...

    def walk(self, patterns: list[str], progress=None) -> dict[str, tuple[int, str]]:
        """Liefert {rel_pfad: (größe, mtime)} aller Dateien, Ausschlüsse beachtet."""
        result: dict[str, tuple[int, str]] = {}
        stack = [""]
        dirs = 0
        while stack:
            rel_dir = stack.pop()
            dirs += 1
            if progress:
                progress(dirs, len(result), rel_dir)
            for name, is_dir, size, mtime in self.listdir(self._abs(rel_dir)):
                if name in (".", ".."):
                    continue
                rel = f"{rel_dir}/{name}" if rel_dir else name
                if is_excluded(rel, is_dir, patterns):
                    continue
                if is_dir:
                    stack.append(rel)
                else:
                    result[rel] = (size, mtime)
        return result


class FTPRemote(Remote):
    def connect(self):
        tls = self.site["protocol"] == "ftps"
        try:
            self.ftp = ftplib.FTP_TLS(timeout=TIMEOUT) if tls else ftplib.FTP(timeout=TIMEOUT)
            self.ftp.connect(self.site["host"], int(self.site["port"] or 21))
            self.ftp.login(self.site["username"], self.password)
            if tls:
                self.ftp.prot_p()
            self.ftp.encoding = "utf-8"
        except ftplib.all_errors as e:
            raise RemoteError(f"Verbindung fehlgeschlagen: {e}") from e

    def close(self):
        try:
            self.ftp.quit()
        except Exception:
            self.ftp.close()

    def listdir(self, abs_path):
        out = []
        try:
            entries = list(self.ftp.mlsd(abs_path, facts=["type", "size", "modify"]))
        except ftplib.error_perm as e:
            if str(e).startswith("500") or str(e).startswith("502"):
                raise RemoteError("Der FTP-Server unterstützt kein MLSD. Bitte SFTP verwenden.") from e
            raise RemoteError(f"Ordner {abs_path} nicht lesbar: {e}") from e
        for name, facts in entries:
            t = facts.get("type", "")
            if t in ("cdir", "pdir"):
                continue
            is_dir = t == "dir"
            if not is_dir and t != "file":
                continue  # Links o. Ä. überspringen
            out.append((name, is_dir, int(facts.get("size", 0) or 0), facts.get("modify", "")))
        return out

    def download(self, rel, local):
        local.parent.mkdir(parents=True, exist_ok=True)
        tmp = local.with_name(local.name + ".wsg-part")
        with open(tmp, "wb") as f:
            self.ftp.retrbinary(f"RETR {self._abs(rel)}", f.write)
        tmp.replace(local)

    def _mkdirs(self, abs_dir):
        parts = abs_dir.strip("/").split("/")
        cur = ""
        for p in parts:
            cur += "/" + p
            try:
                self.ftp.mkd(cur)
            except ftplib.error_perm:
                pass

    def upload(self, local, rel):
        self._mkdirs(posixpath.dirname(self._abs(rel)))
        with open(local, "rb") as f:
            self.ftp.storbinary(f"STOR {self._abs(rel)}", f)

    def delete(self, rel):
        self.ftp.delete(self._abs(rel))


class SFTPRemote(Remote):
    def connect(self):
        known = DATA_DIR / "known_hosts"
        known.touch(exist_ok=True)
        self.ssh = paramiko.SSHClient()
        self.ssh.load_host_keys(str(known))
        # Trust on first use: Schlüssel wird beim ersten Kontakt gespeichert,
        # danach führt ein geänderter Serverschlüssel zu einem Fehler.
        self.ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            self.ssh.connect(self.site["host"], port=int(self.site["port"] or 22),
                             username=self.site["username"], password=self.password,
                             timeout=TIMEOUT, allow_agent=False, look_for_keys=False)
            self.ssh.save_host_keys(str(known))
            self.sftp = self.ssh.open_sftp()
        except Exception as e:
            raise RemoteError(f"Verbindung fehlgeschlagen: {e}") from e

    def close(self):
        self.sftp.close()
        self.ssh.close()

    def listdir(self, abs_path):
        out = []
        try:
            entries = self.sftp.listdir_attr(abs_path)
        except IOError as e:
            raise RemoteError(f"Ordner {abs_path} nicht lesbar: {e}") from e
        for a in entries:
            if stat.S_ISLNK(a.st_mode or 0):
                continue
            is_dir = stat.S_ISDIR(a.st_mode or 0)
            if not is_dir and not stat.S_ISREG(a.st_mode or 0):
                continue
            out.append((a.filename, is_dir, a.st_size or 0, str(a.st_mtime or "")))
        return out

    def download(self, rel, local):
        local.parent.mkdir(parents=True, exist_ok=True)
        tmp = local.with_name(local.name + ".wsg-part")
        self.sftp.get(self._abs(rel), str(tmp))
        tmp.replace(local)

    def upload(self, local, rel):
        target = self._abs(rel)
        cur = "" if target.startswith("/") else "."
        for p in posixpath.dirname(target).strip("/").split("/"):
            if not p:
                continue
            cur += "/" + p
            try:
                self.sftp.stat(cur)
            except IOError:
                self.sftp.mkdir(cur)
        self.sftp.put(str(local), target)

    def delete(self, rel):
        self.sftp.remove(self._abs(rel))


def open_remote(site: dict, password: str) -> Remote:
    if site["protocol"] in ("sftp", "ssh"):
        return SFTPRemote(site, password)
    return FTPRemote(site, password)
