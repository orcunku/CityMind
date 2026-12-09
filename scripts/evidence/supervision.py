"""Bounded ownership of subprocesses on Linux."""

import ctypes
import os
from pathlib import Path
import signal
import subprocess
import time


def libc():
    return ctypes.CDLL(None, use_errno=True)


def checked(result):
    if result == -1:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return result


class Pidfd:
    """Linux pidfd operations with a single selected backend and flags zero."""

    def __init__(self, process_api=os, signal_api=signal, load_libc=libc):
        native_open = getattr(process_api, "pidfd_open", None)
        native_send = getattr(signal_api, "pidfd_send_signal", None)
        if callable(native_open) and callable(native_send):
            self.backend = "native"
            self._open, self._send = native_open, native_send
            return
        try:
            library = load_libc()
            self._open = library.pidfd_open
            self._send = library.pidfd_send_signal
        except (AttributeError, OSError) as error:
            raise RuntimeError("no complete pidfd backend available") from error
        self._open.argtypes = [ctypes.c_int, ctypes.c_uint]
        self._open.restype = ctypes.c_int
        self._send.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint]
        self._send.restype = ctypes.c_int
        self.backend = "libc"

    def open(self, pid):
        """Return a descriptor owned by the caller."""
        return checked(self._open(pid, 0))

    def send(self, fd, signum):
        checked(self._send(fd, signum, None, 0))


def prctl(option, arg):
    call = libc().prctl
    call.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    call.restype = ctypes.c_int
    return checked(call(option, arg, 0, 0, 0))


def become_subreaper():
    prctl(36, 1)


def is_subreaper():
    value = ctypes.c_int()
    prctl(37, ctypes.addressof(value))
    return bool(value.value)
def process_identity(pid):
    try:
        # The command name may contain spaces and parentheses.
        rest = (Path("/proc") / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()
    except (FileNotFoundError, ProcessLookupError):
        return None
    return int(rest[1]), int(rest[2]), int(rest[3]), int(rest[19])


def send_owned(pid, identity, signum):
    backend = Pidfd()
    try:
        fd = backend.open(pid)
    except ProcessLookupError:
        return False
    try:
        if process_identity(pid) != identity:
            return False
        backend.send(fd, signum)
        return True
    except ProcessLookupError:
        return False
    finally:
        os.close(fd)


def adopted_children():
    pid = os.getpid()
    children = Path(f"/proc/{pid}/task/{pid}/children").read_text()
    for value in children.split():
        child = int(value)
        identity = process_identity(child)
        if identity and identity[0] == pid:
            yield child, identity


def clean_adopted(timeout=4):
    """Stop only children reparented to this dedicated supervisor."""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        children = list(adopted_children())
        if not children:
            return
        signum = signal.SIGTERM if end - time.monotonic() > timeout / 2 else signal.SIGKILL
        for pid, identity in children:
            send_owned(pid, identity, signum)
            try:
                os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                continue
        time.sleep(0.05)
    if list(adopted_children()):
        raise RuntimeError("owned descendants remained after cleanup")


class SupervisionFailure(RuntimeError):
    def __init__(self, cause, observed_exit):
        super().__init__(str(cause))
        self.observed_exit = observed_exit


def capture(argv, *, cwd, env, stdout, stderr, ceiling, observe=None, install_handlers=True):
    """Capture a direct child's actual exit and reap its owned descendants."""
    become_subreaper()
    pending = []

    def forward(signum, _frame):
        if not pending:
            pending.append(signum)

    previous = (
        {sig: signal.signal(sig, forward) for sig in (signal.SIGINT, signal.SIGTERM)}
        if install_handlers else {}
    )
    try:
        process = subprocess.Popen(
            argv, cwd=cwd, env=env, stdout=stdout, stderr=stderr, start_new_session=True,
        )
        identity = process_identity(process.pid)
        deadline = time.monotonic() + ceiling
        forwarded = False
        failure = None
        try:
            while process.poll() is None:
                now = time.monotonic()
                if observe is not None:
                    observe(process.pid, identity)
                if pending and not forwarded:
                    if identity:
                        send_owned(process.pid, identity, pending[0])
                    forwarded = True
                    deadline = min(deadline, now + 4)
                if now >= deadline:
                    if identity:
                        send_owned(process.pid, identity, signal.SIGKILL)
                    break
                time.sleep(0.02)
            process.wait(timeout=4)
        except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as error:
            failure = error
        finally:
            try:
                if process.poll() is None:
                    if identity:
                        send_owned(process.pid, identity, getattr(failure, "signum", signal.SIGTERM))
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        if identity:
                            send_owned(process.pid, identity, signal.SIGKILL)
                        process.wait(timeout=4)
            finally:
                clean_adopted()
        if failure is not None:
            raise SupervisionFailure(failure, process.returncode)
        return process.returncode
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
