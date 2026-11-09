"""Upload the built site to a web host over FTPS (FTP over TLS), e.g. Hostinger, cPanel hosting.

Incremental: the remote copy of manifest.json (sha256 per file) is compared with the new build,
so only new/changed files are uploaded and files that no longer exist are deleted. manifest.json
is uploaded last, so an interrupted deploy is simply completed by the next run.

Settings (environment / GitHub secrets):
  DEPLOY_FTP_HOST      FTP server (Hostinger: hPanel → Files → FTP Accounts, "FTP IP / hostname")
  DEPLOY_FTP_USER      FTP username (best: a dedicated account limited to the site's folder)
  DEPLOY_FTP_PASSWORD  its password
  DEPLOY_FTP_DIR       folder the site lives in, relative to the FTP account's home ("/" if the
                       account is already limited to the subdomain folder)
  DEPLOY_FTP_PORT      default 21
  DEPLOY_FTP_TLS       on (default: encrypted, certificate verified) | insecure (encrypted, certificate
                       not verified) | off (plain FTP; not recommended)
  DEPLOY_FTP_TLS_NAME  name the certificate must be valid for, when it isn't the FTP hostname.
                       Hostinger: hstgr.io (its FTP servers present a *.hstgr.io certificate)
"""
from __future__ import annotations

import ftplib
import io
import json
import logging
import posixpath
import ssl
import time
from pathlib import Path
from typing import Optional

from .env import env

log = logging.getLogger(__name__)


class _ReusingFTP_TLS(ftplib.FTP_TLS):
    """FTP over TLS that
    - reuses the control connection's TLS session for data connections (required by Pure-FTPd,
      vsftpd, ProFTPD; Python's ftplib doesn't do it by default), and
    - can verify the certificate against a different name than the host we connect to
      (shared hosts like Hostinger present a certificate for their own domain, e.g. *.hstgr.io)."""

    tls_name: Optional[str] = None

    def _name(self) -> str:
        return self.tls_name or self.host

    def auth(self):
        resp = self.voidcmd("AUTH TLS")
        self.sock = self.context.wrap_socket(self.sock, server_hostname=self._name())
        self.file = self.sock.makefile(mode="r", encoding=self.encoding)
        return resp

    def ntransfercmd(self, cmd, rest=None):
        conn, size = ftplib.FTP.ntransfercmd(self, cmd, rest)
        if self._prot_p:
            conn = self.context.wrap_socket(conn, server_hostname=self._name(), session=self.sock.session)
        return conn, size


def settings_from_env() -> Optional[dict]:
    host = env("DEPLOY_FTP_HOST")
    if not host:
        return None
    return {
        "host": host,
        "port": int(env("DEPLOY_FTP_PORT") or 21),
        "user": env("DEPLOY_FTP_USER"),
        "password": env("DEPLOY_FTP_PASSWORD"),
        "dir": env("DEPLOY_FTP_DIR") or "/",
        "tls": (env("DEPLOY_FTP_TLS") or "on").lower(),
        "tls_name": env("DEPLOY_FTP_TLS_NAME") or None,
    }


def _connect(s: dict) -> ftplib.FTP:
    if s["tls"] == "off":
        ftp = ftplib.FTP()
    else:
        ctx = ssl.create_default_context()
        if s["tls"] == "insecure":
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        ftp = _ReusingFTP_TLS(context=ctx)
        ftp.tls_name = s.get("tls_name")
    ftp.connect(s["host"], s["port"], timeout=60)
    try:
        ftp.login(s["user"], s["password"])
    except ssl.SSLCertVerificationError as e:
        raise RuntimeError(
            f"The FTP server's TLS certificate isn't valid for '{s.get('tls_name') or s['host']}' "
            f"({e.verify_message}). Set the repository variable DEPLOY_FTP_TLS_NAME to the name on the "
            "certificate (Hostinger: hstgr.io), or DEPLOY_FTP_TLS=insecure (encrypted, not verified).") from None
    if s["tls"] != "off":
        ftp.prot_p()  # encrypt file transfers too, not just the login
    ftp.set_pasv(True)
    return ftp


def _remote_manifest(ftp: ftplib.FTP, base: str) -> tuple[dict, bool]:
    """Returns (files, session_ok). A failed RETR can leave a TLS data channel half-open on some
    servers, so we check the file exists first (SIZE) and ask for a reconnect if RETR still fails."""
    path = posixpath.join(base, "manifest.json")
    try:
        ftp.voidcmd("TYPE I")
        ftp.size(path)
    except ftplib.error_perm as e:
        if str(e).startswith("550"):
            return {}, True           # first deploy: no manifest yet, upload everything
        # SIZE not supported (500/502): fall through and just try to download it
    buf = io.BytesIO()
    try:
        ftp.retrbinary(f"RETR {path}", buf.write)
    except ftplib.error_perm:
        return {}, False
    try:
        return json.loads(buf.getvalue().decode() or "{}").get("files", {}), True
    except ValueError:
        return {}, True


def _ensure_dirs(ftp: ftplib.FTP, base: str, rel_dir: str, made: set) -> None:
    path = base
    for part in [p for p in rel_dir.split("/") if p]:
        path = posixpath.join(path, part)
        if path in made:
            continue
        try:
            ftp.mkd(path)
        except ftplib.error_perm:
            pass  # already exists
        made.add(path)


def deploy(site_dir: str | Path, settings: Optional[dict] = None, *, dry_run: bool = False) -> dict:
    s = settings or settings_from_env()
    if not s:
        raise RuntimeError("DEPLOY_FTP_HOST is not set")
    site = Path(site_dir)
    local = json.loads((site / "manifest.json").read_text())["files"]
    started = time.monotonic()
    ftp = _connect(s)
    try:
        base = s["dir"].rstrip("/") or "/"
        remote, ok = _remote_manifest(ftp, base)
        if not ok:
            try:
                ftp.quit()
            except Exception:
                ftp.close()
            ftp = _connect(s)
        last = {"manifest.json", "build.json"}  # written at the very end
        changed = sorted(p for p, h in local.items() if remote.get(p) != h and p not in last)
        removed = sorted(p for p in remote if p not in local and p not in last)
        log.info("deploy: %d files in build, %d changed/new, %d to delete", len(local), len(changed), len(removed))
        if dry_run:
            return {"changed": changed, "removed": removed}
        made: set = set()
        for rel in changed:
            _ensure_dirs(ftp, base, posixpath.dirname(rel), made)
            with open(site / rel, "rb") as fh:
                ftp.storbinary(f"STOR {posixpath.join(base, rel)}", fh)
        for rel in removed:
            try:
                ftp.delete(posixpath.join(base, rel))
            except ftplib.error_perm as e:
                log.warning("could not delete %s: %s", rel, e)
        for rel in ("build.json", "manifest.json"):
            with open(site / rel, "rb") as fh:
                ftp.storbinary(f"STOR {posixpath.join(base, rel)}", fh)
    finally:
        try:
            ftp.quit()
        except Exception:
            ftp.close()
    took = time.monotonic() - started
    log.info("deploy: uploaded %d, deleted %d in %.1fs", len(changed) + 2, len(removed), took)
    return {"uploaded": len(changed) + 2, "deleted": len(removed), "seconds": round(took, 1)}
