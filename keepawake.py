#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
==============================================================================
 KeepAwake - Professional System Wake Lock Utility
==============================================================================
 A cross-platform Python utility that prevents the operating system from
 entering sleep / idle / screensaver / display-off states for as long as the
 process is running. No timeout needs to be configured: once started, the
 computer is kept awake FOREVER (until the process is terminated).

 Supported platforms:
   * Windows  - SetThreadExecutionState (kernel32) with ES_CONTINUOUS
   * macOS    - IOPMAssertion (IOKit) via ctypes
   * Linux    - systemd-inhibit (if available) / xset / caffeinate fallback

 Author : KeepAwake Project
 License: MIT
 Version: 1.0.0
==============================================================================
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import datetime
import errno
import logging
import os
import platform
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, List, Optional, Tuple


# =============================================================================
# SECTION 1 : CONSTANTS & CONFIGURATION
# =============================================================================

APP_NAME = "KeepAwake"
APP_VERSION = "1.0.0"
APP_TAGLINE = "Keep your computer awake. Forever. No timeouts."

DEFAULT_TICK_SECONDS = 30.0
DEFAULT_LOG_FORMAT = "%(asctime)s [%(levelname)-8s] %(name)s: %(message)s"
DEFAULT_LOG_DATE = "%Y-%m-%d %H:%M:%S"

IS_WINDOWS = os.name == "nt"
IS_MACOS = sys.platform == "darwin"
IS_LINUX = sys.platform.startswith("linux")

# Windows SetThreadExecutionState flags
ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001
ES_DISPLAY_REQUIRED = 0x00000002
ES_AWAYMODE_REQUIRED = 0x00000040
ES_USER_PRESENT = 0x00000004

# macOS IOPMAssertion types
K_IOPM_ASSERTION_LEVEL_ON = 255
K_IOPM_ASSERTION_LEVEL_OFF = 0

# systemd-inhibit modes
SYSTEMD_INHIBIT_MODES = {
    "sleep": "sleep",
    "idle": "idle",
    "handle-lid-switch": "handle-lid-switch",
    "handle-power-key": "handle-power-key",
    "handle-suspend-key": "handle-suspend-key",
    "handle-hibernate-key": "handle-hibernate-key",
}


# =============================================================================
# SECTION 2 : ENUMERATIONS & DATA CLASSES
# =============================================================================

class WakeMode(Enum):
    """The wake-lock intensity requested by the user."""
    SYSTEM_ONLY = "system"       # prevent sleep, allow display off
    DISPLAY = "display"          # prevent sleep AND display off
    PRESENTATION = "presentation"  # display required + user present
    AWAYMODE = "awaymode"        # Windows away-mode (media server)

    def __str__(self) -> str:
        return self.value


class PlatformKind(Enum):
    WINDOWS = "windows"
    MACOS = "macos"
    LINUX = "linux"
    UNKNOWN = "unknown"


@dataclass
class RunStats:
    """Runtime statistics for the keep-awake loop."""
    started_at: datetime.datetime = field(default_factory=datetime.datetime.now)
    ticks: int = 0
    acquire_count: int = 0
    release_count: int = 0
    errors: int = 0
    last_error: Optional[str] = None

    def uptime(self) -> datetime.timedelta:
        return datetime.datetime.now() - self.started_at

    def uptime_human(self) -> str:
        td = self.uptime()
        total = int(td.total_seconds())
        hours, rem = divmod(total, 3600)
        minutes, seconds = divmod(rem, 60)
        return f"{hours:02d}:{minutes:02d}:{seconds:02d}"


@dataclass
class BackendInfo:
    """Metadata describing the active backend."""
    name: str
    platform: PlatformKind
    description: str
    supports_display: bool = True
    supports_system: bool = True
    supports_awaymode: bool = False


# =============================================================================
# SECTION 3 : LOGGING SETUP
# =============================================================================

class LoggerFactory:
    """Creates a configured logger for the application."""

    _initialised = False

    @classmethod
    def setup(
        cls,
        level: int = logging.INFO,
        logfile: Optional[str] = None,
        verbose: bool = False,
    ) -> logging.Logger:
        if cls._initialised:
            return logging.getLogger(APP_NAME)

        root = logging.getLogger(APP_NAME)
        root.setLevel(logging.DEBUG if verbose else level)
        root.propagate = False

        formatter = logging.Formatter(DEFAULT_LOG_FORMAT, DEFAULT_LOG_DATE)

        console = logging.StreamHandler(sys.stdout)
        console.setLevel(logging.DEBUG if verbose else level)
        console.setFormatter(formatter)
        root.addHandler(console)

        if logfile:
            try:
                file_handler = logging.FileHandler(logfile, encoding="utf-8")
                file_handler.setLevel(logging.DEBUG)
                file_handler.setFormatter(formatter)
                root.addHandler(file_handler)
            except OSError as exc:
                root.warning("Could not open logfile %s: %s", logfile, exc)

        cls._initialised = True
        return root


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"{APP_NAME}.{name}")


# =============================================================================
# SECTION 4 : ABSTRACT BACKEND
# =============================================================================

class WakeLockBackend:
    """Base class for all platform-specific backends."""

    def __init__(self, mode: WakeMode) -> None:
        self.mode = mode
        self.log = get_logger(self.__class__.__name__)
        self._acquired = False
        self._lock = threading.RLock()

    # -- metadata -------------------------------------------------------------
    @property
    def info(self) -> BackendInfo:
        raise NotImplementedError

    # -- lifecycle ------------------------------------------------------------
    def acquire(self) -> bool:
        raise NotImplementedError

    def refresh(self) -> bool:
        """Re-assert the wake lock. Called periodically by the tick loop."""
        return self.acquire()

    def release(self) -> None:
        raise NotImplementedError

    # -- helpers --------------------------------------------------------------
    @property
    def acquired(self) -> bool:
        with self._lock:
            return self._acquired

    def _mark_acquired(self) -> None:
        with self._lock:
            self._acquired = True

    def _mark_released(self) -> None:
        with self._lock:
            self._acquired = False


# =============================================================================
# SECTION 5 : WINDOWS BACKEND
# =============================================================================

class WindowsBackend(WakeLockBackend):
    """
    Uses SetThreadExecutionState from kernel32.dll.

    Because we pass ES_CONTINUOUS the state persists until we explicitly
    clear it (or the process exits). Calling the function periodically is
    still done as a safety net (in case another process resets the state).
    """

    def __init__(self, mode: WakeMode) -> None:
        super().__init__(mode)
        self._kernel32 = None
        self._last_flags = 0

    @property
    def info(self) -> BackendInfo:
        return BackendInfo(
            name="Windows SetThreadExecutionState",
            platform=PlatformKind.WINDOWS,
            description="kernel32!SetThreadExecutionState with ES_CONTINUOUS",
            supports_display=True,
            supports_system=True,
            supports_awaymode=True,
        )

    def _load(self) -> bool:
        if self._kernel32 is not None:
            return True
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.SetThreadExecutionState.argtypes = [ctypes.c_uint]
            kernel32.SetThreadExecutionState.restype = ctypes.c_uint
            self._kernel32 = kernel32
            return True
        except Exception as exc:  # pragma: no cover - windows-only
            self.log.error("Failed to load kernel32: %s", exc)
            return False

    def _flags_for_mode(self) -> int:
        if self.mode is WakeMode.DISPLAY:
            return ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED
        if self.mode is WakeMode.PRESENTATION:
            return (
                ES_CONTINUOUS
                | ES_SYSTEM_REQUIRED
                | ES_DISPLAY_REQUIRED
                | ES_USER_PRESENT
            )
        if self.mode is WakeMode.AWAYMODE:
            return ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_AWAYMODE_REQUIRED
        # SYSTEM_ONLY
        return ES_CONTINUOUS | ES_SYSTEM_REQUIRED

    def acquire(self) -> bool:
        if not self._load():
            return False
        flags = self._flags_for_mode()
        try:
            prev = self._kernel32.SetThreadExecutionState(flags)
            if prev == 0:
                err = ctypes.get_last_error()
                self.log.error(
                    "SetThreadExecutionState failed (flags=0x%08X, err=%d)",
                    flags,
                    err,
                )
                return False
            self._last_flags = flags
            self._mark_acquired()
            self.log.debug(
                "Wake lock set (flags=0x%08X, prev=0x%08X)", flags, prev
            )
            return True
        except Exception as exc:  # pragma: no cover
            self.log.error("SetThreadExecutionState exception: %s", exc)
            return False

    def release(self) -> None:
        if not self._load():
            return
        try:
            self._kernel32.SetThreadExecutionState(ES_CONTINUOUS)
            self._mark_released()
            self.log.info("Wake lock released (ES_CONTINUOUS only)")
        except Exception as exc:  # pragma: no cover
            self.log.error("Failed to release wake lock: %s", exc)


# =============================================================================
# SECTION 6 : MACOS BACKEND
# =============================================================================

class MacOSBackend(WakeLockBackend):
    """
    Uses IOPMAssertionCreateWithName from the IOKit framework to create a
    power-management assertion that persists for the lifetime of the process.
    """

    # Assertion type names
    ASSERTION_TYPES = {
        WakeMode.SYSTEM_ONLY: "PreventUserIdleSystemSleep",
        WakeMode.DISPLAY: "PreventUserIdleDisplaySleep",
        WakeMode.PRESENTATION: "PreventUserIdleDisplaySleep",
        WakeMode.AWAYMODE: "PreventUserIdleSystemSleep",
    }

    def __init__(self, mode: WakeMode) -> None:
        super().__init__(mode)
        self._iokit = None
        self._cf = None
        self._assertion_id = 0
        self._loaded = False

    @property
    def info(self) -> BackendInfo:
        return BackendInfo(
            name="macOS IOPMAssertion",
            platform=PlatformKind.MACOS,
            description="IOPMAssertionCreateWithName (IOKit)",
            supports_display=True,
            supports_system=True,
            supports_awaymode=False,
        )

    def _load_frameworks(self) -> bool:
        if self._loaded:
            return True
        try:
            iokit_path = ctypes.util.find_library("IOKit")
            cf_path = ctypes.util.find_library("CoreFoundation")
            if not iokit_path or not cf_path:
                self.log.error("IOKit/CoreFoundation not found")
                return False
            self._iokit = ctypes.cdll.LoadLibrary(iokit_path)
            self._cf = ctypes.cdll.LoadLibrary(cf_path)

            # CFStringCreateWithCString
            self._cf.CFStringCreateWithCString.argtypes = [
                ctypes.c_void_p,
                ctypes.c_char_p,
                ctypes.c_uint32,
            ]
            self._cf.CFStringCreateWithCString.restype = ctypes.c_void_p
            self._cf.CFRelease.argtypes = [ctypes.c_void_p]
            self._cf.CFRelease.restype = None

            # IOPMAssertionCreateWithName
            self._iokit.IOPMAssertionCreateWithName.argtypes = [
                ctypes.c_void_p,
                ctypes.c_uint32,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_uint32),
            ]
            self._iokit.IOPMAssertionCreateWithName.restype = ctypes.c_int

            # IOPMAssertionRelease
            self._iokit.IOPMAssertionRelease.argtypes = [ctypes.c_uint32]
            self._iokit.IOPMAssertionRelease.restype = ctypes.c_int

            self._loaded = True
            return True
        except Exception as exc:  # pragma: no cover
            self.log.error("Failed to load macOS frameworks: %s", exc)
            return False

    def _make_cfstring(self, text: str):
        return self._cf.CFStringCreateWithCString(
            None, text.encode("utf-8"), 0x08000100  # kCFStringEncodingUTF8
        )

    def acquire(self) -> bool:
        if not self._load_frameworks():
            return False
        if self._assertion_id:
            # already acquired; refresh is a no-op for macOS assertions
            return True

        assertion_type = self.ASSERTION_TYPES.get(
            self.mode, "PreventUserIdleSystemSleep"
        )
        reason = f"{APP_NAME} keeping system awake ({self.mode.value})"

        cf_type = self._make_cfstring(assertion_type)
        cf_reason = self._make_cfstring(reason)

        assertion_id = ctypes.c_uint32(0)
        try:
            rc = self._iokit.IOPMAssertionCreateWithName(
                cf_type,
                K_IOPM_ASSERTION_LEVEL_ON,
                cf_reason,
                ctypes.byref(assertion_id),
            )
            if rc != 0:
                self.log.error(
                    "IOPMAssertionCreateWithName failed (rc=%d)", rc
                )
                return False
            self._assertion_id = assertion_id.value
            self._mark_acquired()
            self.log.debug(
                "IOPMAssertion created (id=%d, type=%s)",
                self._assertion_id,
                assertion_type,
            )
            return True
        finally:
            self._cf.CFRelease(cf_type)
            self._cf.CFRelease(cf_reason)

    def release(self) -> None:
        if not self._loaded or not self._assertion_id:
            return
        try:
            rc = self._iokit.IOPMAssertionRelease(self._assertion_id)
            if rc != 0:
                self.log.warning("IOPMAssertionRelease returned %d", rc)
            else:
                self.log.info(
                    "IOPMAssertion released (id=%d)", self._assertion_id
                )
            self._assertion_id = 0
            self._mark_released()
        except Exception as exc:  # pragma: no cover
            self.log.error("Failed to release IOPMAssertion: %s", exc)


# =============================================================================
# SECTION 7 : LINUX BACKEND
# =============================================================================

class LinuxBackend(WakeLockBackend):
    """
    On Linux there is no single universal API. We try, in order:

      1. systemd-inhibit  (preferred on modern distros)
      2. xset s off / xset -dpms  (X11 sessions)
      3. caffeinate-like fallback: a child process that runs forever
         holding an inhibitor lock via dbus-send (best-effort)

    The chosen strategy is stored so that release() can undo it.
    """

    def __init__(self, mode: WakeMode) -> None:
        super().__init__(mode)
        self._strategy: Optional[str] = None
        self._child: Optional[subprocess.Popen] = None
        self._xset_available: bool = shutil.which("xset") is not None
        self._systemd_available: bool = (
            shutil.which("systemd-inhibit") is not None
        )

    @property
    def info(self) -> BackendInfo:
        if self._systemd_available:
            name = "systemd-inhibit"
            desc = "systemd-inhibit child process holding an inhibitor lock"
        elif self._xset_available:
            name = "X11 xset"
            desc = "xset s off / xset -dpms to disable blanking and DPMS"
        else:
            name = "Linux best-effort"
            desc = "No supported mechanism detected"
        return BackendInfo(
            name=name,
            platform=PlatformKind.LINUX,
            description=desc,
            supports_display=True,
            supports_system=True,
            supports_awaymode=False,
        )

    # -- strategies -----------------------------------------------------------
    def _acquire_systemd(self) -> bool:
        if self._child and self._child.poll() is None:
            return True
        what_parts = ["idle"]
        if self.mode in (WakeMode.DISPLAY, WakeMode.PRESENTATION):
            what_parts.append("sleep")
        else:
            what_parts.append("sleep")
        what = ":".join(what_parts)
        cmd = [
            "systemd-inhibit",
            "--what=" + what,
            "--who=" + APP_NAME,
            "--why=" + f"{APP_NAME} keeping system awake",
            "--mode=block",
            "sleep",
            "infinity",
        ]
        try:
            self._child = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
            )
            self._strategy = "systemd"
            self._mark_acquired()
            self.log.info("Acquired inhibitor lock via systemd-inhibit (pid=%d)", self._child.pid)
            return True
        except Exception as exc:
            self.log.warning("systemd-inhibit failed: %s", exc)
            return False

    def _acquire_xset(self) -> bool:
        if not self._xset_available:
            return False
        try:
            subprocess.run(["xset", "s", "off"], check=False)
            subprocess.run(["xset", "-dpms"], check=False)
            if self.mode in (WakeMode.DISPLAY, WakeMode.PRESENTATION):
                subprocess.run(["xset", "s", "noblank"], check=False)
            self._strategy = "xset"
            self._mark_acquired()
            self.log.info("Acquired wake lock via xset")
            return True
        except Exception as exc:
            self.log.warning("xset failed: %s", exc)
            return False

    def acquire(self) -> bool:
        # If a previous strategy is active, try to re-use it.
        if self._strategy == "systemd":
            if self._child and self._child.poll() is None:
                return True
            # child died -> recreate
            self._child = None
            self._strategy = None
        if self._strategy == "xset":
            # xset is idempotent; re-run to be safe
            return self._acquire_xset()

        if self._systemd_available and self._acquire_systemd():
            return True
        if self._xset_available and self._acquire_xset():
            return True
        self.log.error(
            "No supported Linux wake-lock mechanism available "
            "(systemd-inhibit / xset both missing)"
        )
        return False

    def refresh(self) -> bool:
        if self._strategy == "systemd":
            if self._child and self._child.poll() is None:
                return True
            self.log.warning("systemd-inhibit child exited; restarting")
            self._child = None
            self._strategy = None
            return self.acquire()
        if self._strategy == "xset":
            return self._acquire_xset()
        return self.acquire()

    def release(self) -> None:
        if self._strategy == "systemd" and self._child:
            try:
                self._child.terminate()
                try:
                    self._child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self._child.kill()
                self.log.info("systemd-inhibit child terminated")
            except Exception as exc:
                self.log.error("Failed to stop systemd-inhibit: %s", exc)
            finally:
                self._child = None
                self._strategy = None
                self._mark_released()
        elif self._strategy == "xset":
            try:
                subprocess.run(["xset", "s", "on"], check=False)
                subprocess.run(["xset", "+dpms"], check=False)
                self.log.info("xset wake lock released")
            except Exception as exc:
                self.log.error("Failed to release xset: %s", exc)
            finally:
                self._strategy = None
                self._mark_released()
        else:
            self._mark_released()


# =============================================================================
# SECTION 8 : NULL / FALLBACK BACKEND
# =============================================================================

class NullBackend(WakeLockBackend):
    """Used when no platform backend could be created (e.g. unknown OS)."""

    @property
    def info(self) -> BackendInfo:
        return BackendInfo(
            name="Null",
            platform=PlatformKind.UNKNOWN,
            description="No supported wake-lock mechanism on this platform",
            supports_display=False,
            supports_system=False,
            supports_awaymode=False,
        )

    def acquire(self) -> bool:
        self.log.warning(
            "NullBackend acquire(): the OS is not supported; nothing was done"
        )
        return False

    def release(self) -> None:
        self.log.debug("NullBackend release()")


# =============================================================================
# SECTION 9 : BACKEND FACTORY
# =============================================================================

class BackendFactory:
    """Detects the platform and instantiates the correct backend."""

    @staticmethod
    def detect_platform() -> PlatformKind:
        if IS_WINDOWS:
            return PlatformKind.WINDOWS
        if IS_MACOS:
            return PlatformKind.MACOS
        if IS_LINUX:
            return PlatformKind.LINUX
        return PlatformKind.UNKNOWN

    @classmethod
    def create(cls, mode: WakeMode) -> WakeLockBackend:
        plat = cls.detect_platform()
        if plat is PlatformKind.WINDOWS:
            return WindowsBackend(mode)
        if plat is PlatformKind.MACOS:
            return MacOSBackend(mode)
        if plat is PlatformKind.LINUX:
            return LinuxBackend(mode)
        return NullBackend(mode)


# =============================================================================
# SECTION 10 : KEEP-AWAKE ENGINE
# =============================================================================

class KeepAwakeEngine:
    """
    The core engine. Owns the backend, drives the tick loop, and exposes
    start() / stop() lifecycle methods that are thread-safe.
    """

    def __init__(
        self,
        mode: WakeMode = WakeMode.DISPLAY,
        tick_seconds: float = DEFAULT_TICK_SECONDS,
        backend: Optional[WakeLockBackend] = None,
    ) -> None:
        self.mode = mode
        self.tick_seconds = max(1.0, float(tick_seconds))
        self.backend = backend or BackendFactory.create(mode)
        self.stats = RunStats()
        self.log = get_logger("Engine")
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._state_lock = threading.RLock()
        self._callbacks: List[Callable[[RunStats], None]] = []

    # -- observer pattern -----------------------------------------------------
    def add_tick_callback(self, cb: Callable[[RunStats], None]) -> None:
        with self._state_lock:
            self._callbacks.append(cb)

    def _fire_callbacks(self) -> None:
        with self._state_lock:
            cbs = list(self._callbacks)
        for cb in cbs:
            try:
                cb(self.stats)
            except Exception as exc:  # pragma: no cover
                self.log.debug("Callback error: %s", exc)

    # -- lifecycle ------------------------------------------------------------
    def acquire_once(self) -> bool:
        ok = self.backend.acquire()
        if ok:
            self.stats.acquire_count += 1
        else:
            self.stats.errors += 1
            self.stats.last_error = "acquire failed"
        return ok

    def run_tick(self) -> None:
        self.stats.ticks += 1
        ok = self.backend.refresh()
        if not ok:
            self.stats.errors += 1
            self.stats.last_error = "refresh failed"
        self._fire_callbacks()

    def _loop(self) -> None:
        self.log.info(
            "Engine loop started (tick=%.1fs, mode=%s, backend=%s)",
            self.tick_seconds,
            self.mode.value,
            self.backend.info.name,
        )
        # Immediate first acquisition
        if not self.acquire_once():
            self.log.warning(
                "Initial acquire failed; will keep retrying on each tick"
            )
        while not self._stop_event.is_set():
            # Wait for the tick interval or until stopped
            if self._stop_event.wait(self.tick_seconds):
                break
            self.run_tick()
        self.log.info("Engine loop exited")

    def start(self, blocking: bool = True) -> None:
        with self._state_lock:
            if self._thread and self._thread.is_alive():
                self.log.warning("Engine already running")
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._loop, name="KeepAwakeEngine", daemon=True
            )
            self._thread.start()
        if blocking:
            self._thread.join()

    def stop(self, timeout: float = 5.0) -> None:
        self.log.info("Stopping engine...")
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        try:
            self.backend.release()
            self.stats.release_count += 1
        except Exception as exc:
            self.log.error("Backend release failed: %s", exc)
            self.stats.errors += 1

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())


# =============================================================================
# SECTION 11 : SIGNAL HANDLING
# =============================================================================

class SignalManager:
    """Installs SIGINT/SIGTERM handlers to gracefully stop the engine."""

    def __init__(self, engine: KeepAwakeEngine) -> None:
        self.engine = engine
        self.log = get_logger("SignalManager")
        self._installed = False

    def install(self) -> None:
        if self._installed:
            return
        try:
            signal.signal(signal.SIGINT, self._handler)
            signal.signal(signal.SIGTERM, self._handler)
            if hasattr(signal, "SIGHUP"):
                signal.signal(signal.SIGHUP, self._handler)
            self._installed = True
            self.log.debug("Signal handlers installed")
        except (ValueError, OSError) as exc:
            self.log.debug("Could not install signal handlers: %s", exc)

    def _handler(self, signum: int, frame) -> None:  # noqa: ARG002
        self.log.info("Received signal %d, shutting down...", signum)
        # Stop asynchronously so we don't deadlock inside the handler
        threading.Thread(target=self.engine.stop, daemon=True).start()


# =============================================================================
# SECTION 12 : STATUS REPORTER
# =============================================================================

class StatusReporter:
    """Prints periodic status lines and provides a pretty summary."""

    def __init__(self, engine: KeepAwakeEngine, interval: float = 60.0) -> None:
        self.engine = engine
        self.interval = interval
        self.log = get_logger("Status")

    def report(self, stats: RunStats) -> None:
        self.log.debug(
            "tick=%d uptime=%s acquires=%d releases=%d errors=%d",
            stats.ticks,
            stats.uptime_human(),
            stats.acquire_count,
            stats.release_count,
            stats.errors,
        )

    def summary(self) -> str:
        s = self.engine.stats
        info = self.engine.backend.info
        lines = [
            "",
            "=" * 62,
            f" {APP_NAME} {APP_VERSION} - Session Summary",
            "=" * 62,
            f" Backend        : {info.name}",
            f" Description    : {info.description}",
            f" Mode           : {self.engine.mode.value}",
            f" Tick interval  : {self.engine.tick_seconds:.1f}s",
            f" Started at     : {s.started_at.strftime(DEFAULT_LOG_DATE)}",
            f" Uptime         : {s.uptime_human()}",
            f" Ticks          : {s.ticks}",
            f" Acquires       : {s.acquire_count}",
            f" Releases       : {s.release_count}",
            f" Errors         : {s.errors}",
            f" Last error     : {s.last_error or 'none'}",
            "=" * 62,
            "",
        ]
        return "\n".join(lines)


# =============================================================================
# SECTION 13 : CLI ARGUMENT PARSER
# =============================================================================

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=APP_NAME,
        description=APP_TAGLINE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python keepawake.py                     # keep awake, display on\n"
            "  python keepawake.py --mode system        # allow display off\n"
            "  python keepawake.py --mode presentation  # strongest lock\n"
            "  python keepawake.py --tick 60 --verbose  # slower tick + debug\n"
        ),
    )
    p.add_argument(
        "--mode",
        choices=[m.value for m in WakeMode],
        default=WakeMode.DISPLAY.value,
        help="Wake-lock intensity (default: display).",
    )
    p.add_argument(
        "--tick",
        type=float,
        default=DEFAULT_TICK_SECONDS,
        metavar="SECONDS",
        help=(
            "How often to refresh the wake lock. Lower = safer but "
            f"more CPU wakeups (default: {DEFAULT_TICK_SECONDS})."
        ),
    )
    p.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Enable debug logging.",
    )
    p.add_argument(
        "--logfile",
        metavar="PATH",
        default=None,
        help="Also write logs to this file.",
    )
    p.add_argument(
        "--status-interval",
        type=float,
        default=60.0,
        metavar="SECONDS",
        help="How often to print a status line (default: 60s).",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Detect backend and report, but don't acquire the lock.",
    )
    p.add_argument(
        "--version",
        action="version",
        version=f"{APP_NAME} {APP_VERSION}",
    )
    return p


# =============================================================================
# SECTION 14 : INTERACTIVE COMMAND LOOP
# =============================================================================

class InteractiveShell:
    """
    When run interactively (TTY), the user can type:
      status  - print stats
      stop    - stop the engine
      quit    - same as stop
      help    - show commands
    """

    COMMANDS = ("status", "stop", "quit", "help", "version")

    def __init__(self, engine: KeepAwakeEngine, reporter: StatusReporter) -> None:
        self.engine = engine
        self.reporter = reporter
        self.log = get_logger("Shell")

    def run(self) -> None:
        while self.engine.running:
            try:
                line = sys.stdin.readline()
            except (OSError, EOFError):
                break
            if not line:
                # EOF -> stop
                self.engine.stop()
                break
            cmd = line.strip().lower()
            if not cmd:
                continue
            if cmd not in self.COMMANDS:
                print(f"Unknown command '{cmd}'. Try 'help'.")
                continue
            if cmd == "help":
                print("Commands: " + ", ".join(self.COMMANDS))
            elif cmd == "status":
                print(self.reporter.summary())
            elif cmd == "version":
                print(f"{APP_NAME} {APP_VERSION}")
            elif cmd in ("stop", "quit"):
                self.engine.stop()
                break


# =============================================================================
# SECTION 15 : DIAGNOSTICS
# =============================================================================

def collect_diagnostics() -> dict:
    """Returns a dictionary of useful diagnostic information."""
    return {
        "app": f"{APP_NAME} {APP_VERSION}",
        "python": sys.version.split()[0],
        "executable": sys.executable,
        "platform": sys.platform,
        "os": platform.platform(),
        "machine": platform.machine(),
        "hostname": socket.gethostname(),
        "user": os.environ.get("USER") or os.environ.get("USERNAME") or "unknown",
        "is_tty": sys.stdout.isatty(),
        "pid": os.getpid(),
    }


def print_diagnostics(logger: logging.Logger) -> None:
    diag = collect_diagnostics()
    logger.debug("Diagnostics: %s", diag)
    for k, v in diag.items():
        logger.debug("  %-12s : %s", k, v)


# =============================================================================
# SECTION 16 : SELF-TEST
# =============================================================================

def selftest(verbose: bool = False) -> int:
    """Verifies that the selected backend can be imported and instantiated."""
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO)
    log = get_logger("SelfTest")
    print(f"{APP_NAME} {APP_VERSION} - self-test")
    print("-" * 60)
    plat = BackendFactory.detect_platform()
    print(f"Platform        : {plat.value}")
    backend = BackendFactory.create(WakeMode.DISPLAY)
    info = backend.info
    print(f"Backend         : {info.name}")
    print(f"Description     : {info.description}")
    print(f"Supports system : {info.supports_system}")
    print(f"Supports display: {info.supports_display}")
    print("-" * 60)
    ok = backend.acquire()
    print(f"Acquire result  : {'OK' if ok else 'FAILED'}")
    if ok:
        backend.release()
        print("Release result  : OK")
    print("-" * 60)
    print("Self-test complete.")
    return 0 if ok else 1


# =============================================================================
# SECTION 17 : MAIN ENTRYPOINT
# =============================================================================

def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    log = LoggerFactory.setup(
        level=logging.DEBUG if args.verbose else logging.INFO,
        logfile=args.logfile,
        verbose=args.verbose,
    )

    log.info("%s %s starting", APP_NAME, APP_VERSION)
    print_diagnostics(log)

    # Resolve mode
    try:
        mode = WakeMode(args.mode)
    except ValueError:
        log.error("Invalid mode: %s", args.mode)
        return 2

    if args.dry_run:
        backend = BackendFactory.create(mode)
        info = backend.info
        print(f"Dry run - backend: {info.name}")
        print(f"           description: {info.description}")
        return 0

    # Build the engine
    engine = KeepAwakeEngine(mode=mode, tick_seconds=args.tick)
    reporter = StatusReporter(engine, interval=args.status_interval)

    # Register a lightweight status callback (used only in verbose mode)
    if args.verbose:
        engine.add_tick_callback(reporter.report)

    # Install graceful shutdown handlers
    SignalManager(engine).install()

    # Banner
    info = engine.backend.info
    print("=" * 62)
    print(f" {APP_NAME} {APP_VERSION} - {APP_TAGLINE}")
    print("=" * 62)
    print(f" Backend : {info.name}")
    print(f" Mode    : {mode.value}")
    print(f" Tick    : {engine.tick_seconds:.1f}s")
    print(f" PID     : {os.getpid()}")
    print("=" * 62)
    print(" Press Ctrl+C to stop. The computer will stay awake until then.")
    print("=" * 62)

    # Run the engine in a worker thread so the main thread can handle the shell
    engine.start(blocking=False)

    if sys.stdin.isatty():
        try:
            InteractiveShell(engine, reporter).run()
        except KeyboardInterrupt:
            print("\nInterrupted by user.")
    else:
        # Non-interactive: just block until Ctrl+C
        try:
            while engine.running:
                time.sleep(0.5)
        except KeyboardInterrupt:
            print("\nInterrupted by user.")

    engine.stop()
    print(reporter.summary())
    log.info("%s stopped", APP_NAME)
    return 0


# =============================================================================
# SECTION 18 : ENTRY GUARD
# =============================================================================

if __name__ == "__main__":
    sys.exit(main())
