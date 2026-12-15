"""Run optional keypad lookahead in an isolated, single-threaded firmware process."""

from contextlib import closing, suppress
from multiprocessing import Pipe
import os
import signal
from stock_panel_raw_keys import stock_action


MAX_CANDIDATES = 3
LOOKAHEAD_IDLE_SECONDS = 0.25


def _discard(candidates):
    for pid, control in candidates.values():
        control.close()
        with suppress(ProcessLookupError):
            os.kill(pid, signal.SIGTERM)
    for pid, _ in candidates.values():
        with suppress(ChildProcessError):
            os.waitpid(pid, 0)
    candidates.clear()


class RejectedPanelInput(RuntimeError):
    """The original panel state is still live after a failed input."""


def _start_contact(session, connection, key, candidates, *, prepared):
    parent, child = Pipe()
    try:
        pid = os.fork()
    except OSError:
        parent.close()
        child.close()
        return None
    if pid:
        child.close()
        return pid, parent
    parent.close()
    for _, inherited_control in candidates.values():
        inherited_control.close()
    adopted = False
    try:
        frame = session.press_raw(key[4:]) if key.startswith("raw-") else session.tap(key)
        child.send(None)
        if child.recv() == "adopt":
            adopted = True
            child.close()
            _publish_and_run(session, connection, frame, lookahead=prepared)
    except EOFError:
        pass
    except Exception as error:
        message = str(error) or type(error).__name__
        with suppress(OSError):
            if adopted:
                connection.send(("error", message))
            else:
                child.send(message)
    finally:
        os._exit(0)


def _prepare(session, connection, keys):
    candidates = {}
    for key in keys[:MAX_CANDIDATES]:
        if connection.poll():
            break
        contact = _start_contact(session, connection, key, candidates, prepared=True)
        if contact is None:
            break
        candidates[key] = contact
    return candidates


def _publish_and_run(session, connection, frame, *, lookahead=False):
    rejected = set()
    while True:
        state = session.state()
        if not rejected:
            connection.send(("panel", (frame, state, lookahead)))
        # Let a pending input or the next clock step reach the live firmware
        # before starting speculative work for the newly published screen.
        keys = [key for key in state["keys"] if key not in rejected]
        candidates = {}
        if keys and not connection.poll(LOOKAHEAD_IDLE_SECONDS):
            candidates = _prepare(session, connection, keys)
        try:
            operation, argument = connection.recv()
            selected = candidates.pop(argument, None) if operation == "tap" else None
            if (operation == "tap" and selected is None and argument.startswith("raw-")
                    and not state.get("displayCatchingUp")):
                selected = candidates.pop(stock_action(argument[4:], state["keys"]), None)
        finally:
            _discard(candidates)

        if operation == "tap":
            if selected is None:
                selected = _start_contact(session, connection, argument, {}, prepared=False)
            if selected is not None:
                pid, control = selected
                try:
                    failure = control.recv()
                    if failure is None:
                        control.send("adopt")
                        os._exit(0)  # The adopted process owns the private socket.
                except (EOFError, OSError):
                    failure = "The firmware input process stopped."
                finally:
                    _discard({argument: (pid, control)})
                connection.send(("rejected", failure))
                rejected.add(argument)
                continue
            frame = session.press_raw(argument[4:]) if argument.startswith("raw-") else session.tap(argument)
        elif operation == "advance":
            frame = session.advance_clock()
        elif operation == "inspect-gatt":
            frame = session.inspect_firmware_gatt()
        elif operation == "rf-input":
            frame = session.update_rf_input(argument)
        else:
            raise ValueError("invalid isolated panel operation")
        rejected.clear()
        lookahead = False


def _run_panel(factory, connection):
    try:
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
        connection.send(("ready", None))
        with closing(factory()) as session:
            frame = session.boot(
                on_startup_panel=lambda png, state: connection.send(("startup", (png, state))),
                on_progress=lambda milliseconds, frames: connection.send(("progress", (milliseconds, frames))),
            )
            _publish_and_run(session, connection, frame)
    except EOFError:
        pass
    except Exception as error:
        with suppress(OSError):
            connection.send(("error", str(error) or type(error).__name__))
    finally:
        os._exit(0)


def _supervise(factory, connection, lifeline):
    """Keep the process group owned until the local worker closes its pipe."""
    try:
        os.setsid()
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGCHLD, signal.SIG_IGN)
        if os.fork() == 0:
            os.close(lifeline)
            _run_panel(factory, connection)
        connection.close()
        os.read(lifeline, 1)
        os.killpg(os.getpgrp(), signal.SIGTERM)
    finally:
        os._exit(0)


class LookaheadPanel:
    def __init__(self, factory):
        self.connection, child = Pipe()
        lifeline, self._stop = os.pipe()
        self._state = None
        self.last_key_used_lookahead = False
        try:
            self.pid = os.fork()
        except BaseException:
            self.connection.close()
            child.close()
            os.close(lifeline)
            os.close(self._stop)
            raise
        if self.pid == 0:
            self.connection.close()
            os.close(self._stop)
            _supervise(factory, child, lifeline)
        child.close()
        os.close(lifeline)
        try:
            if self.connection.recv() != ("ready", None):
                raise RuntimeError("isolated panel failed to start")
        except BaseException:
            self.close()
            raise

    def boot(self, on_startup_panel=None, *, on_progress=None):
        return self._receive(on_startup_panel, on_progress)

    def state(self):
        return self._state

    def _receive(self, on_startup_panel=None, on_progress=None):
        while True:
            try:
                kind, result = self.connection.recv()
            except EOFError as error:
                raise RuntimeError("isolated firmware process closed its connection") from error
            if kind == "panel":
                frame, self._state, self.last_key_used_lookahead = result
                return frame
            if kind == "error":
                raise RuntimeError(result)
            if kind == "rejected":
                raise RejectedPanelInput(result)
            callback = on_startup_panel if kind == "startup" else on_progress
            if callback is not None:
                callback(*result)

    def tap(self, key):
        if self._state is None or key not in self._state["keys"]:
            raise ValueError("unsupported key for isolated stock panel")
        return self._command("tap", key)

    def press_raw(self, key):
        if self._state is None or key not in self._state.get("rawKeys", ()):
            raise ValueError("unavailable physical key")
        return self._command("tap", "raw-" + key)

    def advance_clock(self):
        return self._command("advance")

    def inspect_firmware_gatt(self):
        return self._command("inspect-gatt")

    def update_rf_input(self, active):
        return self._command("rf-input", active)

    def _command(self, operation, argument=None):
        self.connection.send((operation, argument))
        return self._receive()

    def close(self):
        if self.pid is None:
            return
        self.connection.close()
        os.close(self._stop)
        with suppress(ChildProcessError):
            os.waitpid(self.pid, 0)
        self.pid = None
