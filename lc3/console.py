"""Keyboard and display for the simulated machine, on POSIX terminals, Windows and pipes."""

import contextlib
import os
import signal
import sys
import time
from collections import deque

try:
    import msvcrt
except ImportError:
    msvcrt = None
    import select
    import termios
    import tty


class Interrupted(Exception):
    """Ctrl-C while the program was waiting for a key."""


class NoInput(Exception):
    """The program wants a character but standard input has ended."""


class Console:
    EMPTY_POLLS = 100000  # polls of a finished input before giving up

    def __init__(self, preset=""):
        self.preset = preset
        self.queue = deque(preset)
        self.interrupted = False
        self.fresh_line = True
        self.is_tty = sys.stdin.isatty()
        self.empty_polls = 0

    def reset(self):
        self.queue = deque(self.preset)
        self.empty_polls = 0

    def write(self, text):
        if text:
            sys.stdout.write(text)
            sys.stdout.flush()
            self.fresh_line = text.endswith("\n")

    def end_line(self):
        """Move to a new line if the program left the cursor mid-line."""
        if not self.fresh_line:
            self.write("\n")

    def unread(self, char):
        self.queue.appendleft(char)

    @contextlib.contextmanager
    def running(self):
        """While the program runs: keys arrive unbuffered, Ctrl-C sets a flag."""
        self.interrupted = False

        def on_interrupt(signum, frame):
            self.interrupted = True

        old_handler = signal.signal(signal.SIGINT, on_interrupt)
        old_mode = None
        if self.is_tty and not msvcrt:
            fd = sys.stdin.fileno()
            old_mode = termios.tcgetattr(fd)
            tty.setcbreak(fd, termios.TCSADRAIN)
        try:
            yield
        finally:
            if old_mode is not None:
                termios.tcsetattr(fd, termios.TCSADRAIN, old_mode)
            signal.signal(signal.SIGINT, old_handler)

    def key(self, wait):
        """One keystroke from the terminal, or None if none arrives within `wait` seconds."""
        if msvcrt:
            if not msvcrt.kbhit():
                time.sleep(wait)
                if not msvcrt.kbhit():
                    return None
            char = msvcrt.getwch()
            if char == "\x03":
                self.interrupted = True
                return None
        else:
            fd = sys.stdin.fileno()
            if not select.select([fd], [], [], wait)[0]:
                return None
            data = os.read(fd, 1)
            if not data:
                raise NoInput()
            char = data.decode("latin-1")
        return "\n" if char == "\r" else char

    def read(self):
        if self.queue:
            return self.queue.popleft()
        if not self.is_tty:
            char = sys.stdin.read(1)
            if not char:
                raise NoInput()
            return char
        while True:
            char = self.key(0.05)
            if self.interrupted:
                raise Interrupted()
            if char is not None:
                return char

    def poll(self):
        if self.queue:
            return self.queue.popleft()
        if self.is_tty:
            return self.key(0)
        char = sys.stdin.read(1)
        if char:
            return char
        self.empty_polls += 1
        if self.empty_polls > self.EMPTY_POLLS:
            raise NoInput()
        return None
