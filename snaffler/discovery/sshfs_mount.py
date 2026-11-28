"""SSHFS-backed "local filesystem" target.

Mounts a remote host's filesystem over SSHFS so it can be scanned with
exactly the same code path as ``--local-fs`` (:class:`LocalTreeWalker`,
the local accessor, etc.) -- no SMB/FTP involved. This is a straight
port of the standalone ``ssh-snaffle.sh`` wrapper script into the
snaffler-ng codebase: :class:`SSHFSMount` mounts the target, hands the
CLI a local directory to scan with the existing ``--local-fs`` logic,
and unmounts again once the scan is done (success, error, or Ctrl-C).

Typical use (see ``snaffler/cli/main.py``)::

    opts = SSHFSOptions(host="10.0.0.5", user="alice", identity="~/.ssh/id_ed25519")
    mount = SSHFSMount(opts)
    try:
        mount_point = mount.mount()
        cfg.targets.local_targets = [str(mount_point)]
        ...  # run the normal local-fs scan against mount_point
    finally:
        mount.unmount()
"""

from __future__ import annotations

import errno
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

logger = logging.getLogger("snaffler")

_WIN_DRIVE_ROOT_SLASH = re.compile(r"^/[A-Za-z]:/$")

#: Mount-state strings returned by :func:`check_mount_state`.
MOUNT_ACTIVE = "active"
MOUNT_STALE = "stale"
MOUNT_NONE = "none"

#: Valid values for ``SSHFSOptions.on_existing_mount``.
ON_EXISTING_MOUNT_MODES = ("ask", "reuse", "remount", "unmount")


class SSHFSMountError(RuntimeError):
    """Raised for any SSHFS setup/mount/unmount failure."""


class SSHFSUnmountOnly(SSHFSMountError):
    """Raised when --ssh-on-existing-mount=unmount cleared a mount and no scan should run.

    Not an error: the caller should treat this as "exit 0, nothing to scan"
    rather than printing it as a failure.
    """


@dataclass
class SSHFSOptions:
    host: str
    user: str
    port: int = 22
    identity: Optional[str] = None
    password: Optional[str] = None
    ssh_opts: list[str] = field(default_factory=list)
    insecure: bool = False
    remote_path: str = "/"
    mount_point: Optional[str] = None
    reconnect: bool = False
    verbose: bool = False
    on_existing_mount: str = "ask"
    keep_mounted: bool = False

    def __post_init__(self) -> None:
        if self.on_existing_mount not in ON_EXISTING_MOUNT_MODES:
            raise SSHFSMountError(
                f"on_existing_mount must be one of {ON_EXISTING_MOUNT_MODES}, got {self.on_existing_mount!r}"
            )


def _require_bin(name: str) -> None:
    if shutil.which(name) is None:
        raise SSHFSMountError(f"required command '{name}' not found in PATH")


def check_mount_state(path: str) -> str:
    """Classify a mountpoint as active, stale, or not-a-mount.

    A FUSE mount can be in three states that matter here, and they are
    NOT the same thing:

    - ``active`` -- registered as a mount AND the filesystem actually responds.
    - ``stale``  -- registered as a mount (or at least unusable) but the
      backing sshfs process has died; any access raises ENOTCONN
      ("Transport endpoint is not connected").
    - ``none``   -- nothing there, a normal (possibly empty) directory.
    """
    is_mount = False
    try:
        is_mount = os.path.ismount(path)
    except OSError:
        is_mount = False

    if is_mount:
        try:
            os.stat(path)
            return MOUNT_ACTIVE
        except OSError:
            return MOUNT_STALE

    # Not reported as a mount by os.path.ismount(), but a dead FUSE
    # endpoint can still throw ENOTCONN on access even then.
    try:
        os.stat(path)
    except OSError as exc:
        if exc.errno == errno.ENOTCONN:
            return MOUNT_STALE
    return MOUNT_NONE


def _force_unmount(path: str) -> bool:
    for argv in (["fusermount", "-u", path], ["umount", "-l", path]):
        if shutil.which(argv[0]) is None:
            continue
        result = subprocess.run(
            argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True
        )
        if result.returncode == 0:
            return True
    return False


class SSHFSMount:
    """Mounts one SSHFS target and unmounts it again on request.

    Not thread-safe; create one instance per target.
    """

    def __init__(self, options: SSHFSOptions) -> None:
        self.opts = options
        self.mount_point: Optional[Path] = None
        self._mount_point_is_temp = False
        self.mounted = False
        self.debug_log: Optional[Path] = None
        self._mount_proc: Optional[subprocess.Popen] = None

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    def mount(self) -> Path:
        """Mount the target, returning the local mountpoint path.

        Raises :class:`SSHFSMountError` on any failure. Safe to call only
        once per instance.
        """
        _require_bin("sshfs")
        if self.opts.password:
            _require_bin("sshpass")

        self._prepare_mount_point()
        remote_path = self._normalize_remote_path(self.opts.remote_path)
        target = f"{self.opts.user}@{self.opts.host}:{remote_path}"

        state = check_mount_state(str(self.mount_point))
        if state != MOUNT_NONE:
            self._handle_existing_mount(state)
            if self.mounted:
                # _handle_existing_mount decided to reuse an active mount.
                return self.mount_point  # type: ignore[return-value]

        sshfs_opts = self._build_sshfs_opts()

        logger.info(f"[ssh] mounting {target} -> {self.mount_point}")
        if self.opts.verbose:
            self._mount_verbose(target, sshfs_opts)
        elif self.opts.password:
            # sshpass can only babysit the exact process it launched --
            # it watches that process's pty for a "password:" prompt.
            # sshfs's default behaviour is to daemonize (fork to the
            # background) as soon as the SSH step begins, and the
            # *parent* exits with status 0 right away, often before the
            # backgrounded child has actually finished authenticating.
            # sshpass then reports a clean exit while the real mount can
            # still fail silently behind it (this is a documented
            # sshpass+sshfs interaction, not specific to this codebase).
            # -f keeps sshfs in the foreground so there's no fork for
            # sshpass to be fooled by; poll for the mount to come up,
            # same approach --ssh-verbose's -d path already uses.
            self._mount_foreground(target, sshfs_opts)
        else:
            self._mount_quiet(target, sshfs_opts)

        self.mounted = True

        try:
            with os.scandir(self.mount_point) as it:
                empty = not any(it)
        except OSError:
            empty = False
        if empty:
            logger.warning(
                f"[ssh] mount is active but appears empty -- check remote-side permissions on {remote_path}"
            )

        return self.mount_point  # type: ignore[return-value]

    def unmount(self) -> None:
        """Unmount (unless --keep-mounted) and clean up a temp mountpoint."""
        if self.mount_point is None:
            return

        if self.mounted and not self.opts.keep_mounted:
            logger.info(f"[ssh] unmounting {self.mount_point}")
            if not _force_unmount(str(self.mount_point)):
                logger.warning(
                    f"[ssh] failed to unmount {self.mount_point}; you may need to clean it up manually"
                )
            if self._mount_proc is not None:
                # Mounted via -f/-d (foreground): that process is still
                # alive, reading /dev/fuse, until the unmount above makes
                # its reads fail. Reap it so it doesn't linger as a zombie.
                try:
                    self._mount_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self._mount_proc.kill()
                    self._mount_proc.wait(timeout=5)
                self._mount_proc = None
        elif self.mounted:
            logger.info(
                f"[ssh] leaving {self.mount_point} mounted (--ssh-keep-mounted)")

        if self._mount_point_is_temp and not self.opts.keep_mounted:
            try:
                os.rmdir(self.mount_point)
            except OSError:
                pass

        self.mounted = False

    def __enter__(self) -> Path:
        return self.mount()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.unmount()

    # ------------------------------------------------------------------ #
    # Internals
    # ------------------------------------------------------------------ #

    def _prepare_mount_point(self) -> None:
        if self.opts.mount_point:
            mp = Path(self.opts.mount_point)
            mp.mkdir(parents=True, exist_ok=True)
            self.mount_point = mp
            self._mount_point_is_temp = False
        else:
            self.mount_point = Path(tempfile.mkdtemp(prefix="ssh-snaffle."))
            self._mount_point_is_temp = True

    @staticmethod
    def _normalize_remote_path(remote_path: str) -> str:
        # Win32-OpenSSH's sftp-server represents drive roots as e.g. "/C:"
        # but rejects a trailing slash on exactly that form ("/C:/" fails
        # LSTAT with a STATUS error). Normalize rather than making the
        # caller remember this quirk.
        if _WIN_DRIVE_ROOT_SLASH.match(remote_path):
            normalized = remote_path.rstrip("/")
            logger.info(
                f"[ssh] normalizing Windows drive-root path '{remote_path}' -> '{normalized}'"
                " (trailing slash breaks Win32-OpenSSH's sftp-server)"
            )
            return normalized
        return remote_path

    def _build_sshfs_opts(self) -> list[str]:
        opts = [
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
            "-o",
            "follow_symlinks",
            "-p",
            str(self.opts.port),
        ]
        if self.opts.reconnect:
            # -o reconnect treats connection/auth problems as transient
            # rather than fatal, which can mask a real auth failure as a
            # silently-empty mount instead of a clean error. Opt-in only.
            opts += ["-o", "reconnect"]
        if self.opts.insecure:
            opts += ["-o", "StrictHostKeyChecking=no",
                     "-o", "UserKnownHostsFile=/dev/null"]
        else:
            # Without this, the FIRST connection ever made to a host blocks
            # on ssh's interactive "can't be established, continue connecting
            # (yes/no)?" host-key prompt. sshpass's pty only answers a
            # "password:" prompt, so that prompt is never answered, ssh
            # blocks forever on reading an answer, and the eventual interrupt
            # of that blocked read is exactly what surfaces here as
            # "sshfs mount failed (exit 6): read: Interrupted system call".
            # accept-new auto-trusts a host seen for the first time while
            # still rejecting a *changed* key on a host already in
            # known_hosts (unlike --ssh-insecure, which disables checking
            # entirely) -- so first-connect labs/Vagrant boxes just work.
            opts += ["-o", "StrictHostKeyChecking=accept-new"]
        if self.opts.identity:
            identity_path = Path(self.opts.identity).expanduser()
            if not identity_path.is_file():
                raise SSHFSMountError(
                    f"identity file not found: {self.opts.identity}")
            opts += ["-o",
                     f"IdentityFile={identity_path}", "-o", "IdentitiesOnly=yes"]
        for raw in self.opts.ssh_opts:
            opts += ["-o", raw]
        return opts

    def _base_argv(self, extra: list[str]) -> list[str]:
        argv = (["sshpass", "-p", self.opts.password]
                if self.opts.password else []) + ["sshfs"]
        return argv + extra

    def _mount_quiet(self, target: str, sshfs_opts: list[str]) -> None:
        argv = self._base_argv([*sshfs_opts, target, str(self.mount_point)])
        result = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            # Detach from the controlling terminal's session/process group --
            # otherwise a job-control signal sent to the foreground group
            # (SIGWINCH on resize, SIGINT, etc.) can EINTR the blocked read()
            # sshfs does while completing the FUSE mount handshake with the
            # fusermount3 helper, which libfuse does not retry. Symptom:
            # "sshfs mount failed (exit 6): read: Interrupted system call".
            start_new_session=True,
        )
        if result.returncode != 0:
            raise SSHFSMountError(
                f"sshfs mount failed (exit {result.returncode}):\n{result.stdout.strip()}"
            )

        # A zero exit code from sshfs does NOT guarantee a working mount --
        # with password/keyboard-interactive auth especially, a rejected
        # login can still leave behind an empty stub directory rather than
        # a hard failure (more likely with --reconnect). Verify the OS
        # actually considers this a mount before trusting it.
        if not os.path.ismount(self.mount_point):
            raise SSHFSMountError(
                f"sshfs reported success but {self.mount_point} is not an actual mount. "
                "This almost always means authentication was rejected (wrong password/key, "
                "or the server disabled that auth method, e.g. 'PasswordAuthentication no'). "
                "Verify credentials work with a plain SSH login first, or re-run with "
                f"--ssh-verbose for full SSH/SFTP debug output: "
                f"ssh {self.opts.user}@{self.opts.host} -p {self.opts.port}"
            )

    def _mount_foreground(self, target: str, sshfs_opts: list[str]) -> None:
        """Mount via ``sshfs -f`` (stay in foreground) and poll for it to come up.

        See the comment at the call site in :meth:`mount` for *why*: this
        is the password-auth (sshpass) path, where the default daemonizing
        behaviour of :meth:`_mount_quiet` can report success without an
        actual working mount.
        """
        fd, log_path = tempfile.mkstemp(prefix="ssh-snaffle-fg.")
        log_path_p = Path(log_path)
        argv = self._base_argv(
            ["-f", *sshfs_opts, target, str(self.mount_point)])

        with os.fdopen(fd, "wb") as log_fh:
            proc = subprocess.Popen(
                argv, stdout=log_fh, stderr=subprocess.STDOUT, start_new_session=True
            )
            self._mount_proc = proc

            state = MOUNT_NONE
            for _ in range(40):  # ~20s
                if proc.poll() is not None:
                    break
                state = check_mount_state(str(self.mount_point))
                if state == MOUNT_ACTIVE:
                    break
                time.sleep(0.5)
            else:
                state = check_mount_state(str(self.mount_point))

        if state == MOUNT_ACTIVE:
            log_path_p.unlink(missing_ok=True)
            return

        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        self._mount_proc = None

        output = log_path_p.read_text(
            errors="replace") if log_path_p.exists() else ""
        log_path_p.unlink(missing_ok=True)
        raise SSHFSMountError(
            "sshfs mount failed (password-auth path):\n"
            f"{output.strip() or '(sshfs printed nothing -- auth was likely rejected immediately)'}\n"
            "Verify credentials work with a plain SSH login first, or re-run with "
            f"--ssh-verbose for full SSH/SFTP debug output: "
            f"ssh {self.opts.user}@{self.opts.host} -p {self.opts.port}"
        )

    def _mount_verbose(self, target: str, sshfs_opts: list[str]) -> None:
        # -d forces sshfs into the foreground with full SSH/SFTP protocol
        # debug output. Since it never returns control on its own, run it
        # in the background, capture output to a log, and poll until the
        # mount comes up or the process dies.
        fd, log_path = tempfile.mkstemp(prefix="ssh-snaffle-debug.")
        self.debug_log = Path(log_path)
        logger.info(
            f"[ssh] verbose mode: capturing full SSH/SFTP debug to {self.debug_log}")

        argv = self._base_argv(
            ["-d", *sshfs_opts, target, str(self.mount_point)])
        with os.fdopen(fd, "wb") as log_fh:
            proc = subprocess.Popen(
                argv, stdout=log_fh, stderr=subprocess.STDOUT, start_new_session=True
            )
            self._mount_proc = proc

            state = MOUNT_NONE
            for _ in range(20):  # ~10s
                if proc.poll() is not None:
                    break
                state = check_mount_state(str(self.mount_point))
                if state == MOUNT_ACTIVE:
                    break
                time.sleep(0.5)
            else:
                state = check_mount_state(str(self.mount_point))

        if state == MOUNT_ACTIVE:
            logger.info(
                f"[ssh] mount is active (full debug log kept at {self.debug_log} for reference)")
            return

        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        self._mount_proc = None

        debug_text = self.debug_log.read_text(
            errors="replace") if self.debug_log.exists() else ""
        print(
            f"----- sshfs/SSH debug output ({self.debug_log}) -----", file=sys.stderr)
        print(debug_text, file=sys.stderr)
        print("---------------------------------------------------", file=sys.stderr)
        raise SSHFSMountError(
            "mount did not come up -- see the exact SSH/SFTP-level failure in the debug "
            f"output above (full log retained at {self.debug_log})"
        )

    def _handle_existing_mount(self, state: str) -> None:
        """Resolve a pre-existing mount/stale-mount at self.mount_point.

        Sets ``self.mounted = True`` if an active mount is being reused
        as-is; otherwise clears it (remount) or raises after unmounting
        (unmount-and-exit), mirroring ssh-snaffle.sh's --on-existing-mount.
        """
        mode = self.opts.on_existing_mount

        if mode == "ask":
            if not sys.stdin.isatty():
                raise SSHFSMountError(
                    f"{self.mount_point} is already {state} and stdin is not a terminal to prompt. "
                    "Re-run with --ssh-on-existing-mount=reuse|remount|unmount "
                    "(reuse is invalid for a stale mount and will be treated as remount)"
                )
            mode = self._prompt_existing_mount(state)

        # A stale mount can never be validly "reused" -- force a remount.
        if state == MOUNT_STALE and mode == "reuse":
            logger.info(
                "[ssh] mount is stale, not active -- treating 'reuse' as 'remount'")
            mode = "remount"

        if mode == "reuse":
            logger.info(
                f"[ssh] reusing existing active mount at {self.mount_point}")
            self.mounted = True
        elif mode == "remount":
            logger.info(
                f"[ssh] clearing {state} mount at {self.mount_point} before remounting")
            if not _force_unmount(str(self.mount_point)):
                raise SSHFSMountError(
                    f"failed to unmount existing mount at {self.mount_point}")
        elif mode == "unmount":
            logger.info(
                f"[ssh] clearing {state} mount at {self.mount_point} and exiting")
            if not _force_unmount(str(self.mount_point)):
                raise SSHFSMountError(
                    f"failed to unmount existing mount at {self.mount_point}")
            raise SSHFSUnmountOnly(
                f"{self.mount_point} unmounted; nothing to scan")

    def _prompt_existing_mount(self, state: str) -> str:
        import click

        if state == MOUNT_STALE:
            click.echo(
                f"[ssh] {self.mount_point} is a STALE/disconnected mount (backing sshfs process "
                "died -- 'Transport endpoint is not connected'). It cannot be reused as-is.",
                err=True,
            )
            choice = click.prompt(
                "Choose an option",
                type=click.Choice(["remount", "unmount"]),
                default="remount",
            )
            return choice

        click.echo(
            f"[ssh] {self.mount_point} is already an active, working mount.", err=True)
        choice = click.prompt(
            "Choose an option",
            type=click.Choice(["reuse", "remount", "unmount"]),
            default="reuse",
        )
        return choice
