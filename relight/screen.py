"""See and press the buttons of a game that needs them.

On Linux the game can run on a screen of its own that nobody sees (Xvfb). Elsewhere
the person, or an agent that controls the desktop, plays the part of the player.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from typing import ClassVar


class ScreenError(Exception):
    pass


class Screen:
    """A private display with one game on it."""

    TOOLS: ClassVar = {"Xvfb": "xvfb", "xdotool": "xdotool", "import": "imagemagick"}

    def __init__(self, size="800x600"):
        missing = [package for tool, package in self.TOOLS.items() if not shutil.which(tool)]
        if missing:
            raise ScreenError(f"a hidden screen needs: {', '.join(missing)}")
        self.size = size
        read, write = os.pipe()
        self.process = subprocess.Popen(
            ["Xvfb", "-displayfd", str(write), "-screen", "0", f"{size}x24", "-nolisten", "tcp"],
            pass_fds=[write], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.close(write)
        with os.fdopen(read) as f:
            number = f.readline().strip()
        if not number:
            raise ScreenError("Xvfb did not start")
        self.display = f":{number}"

    @property
    def env(self):
        return {**os.environ, "DISPLAY": self.display}

    def _do(self, *args):
        try:
            subprocess.run(["xdotool", *map(str, args)], env=self.env, check=True, timeout=10, capture_output=True)
        except subprocess.CalledProcessError as exc:
            raise ScreenError(exc.stderr.decode(errors="replace").strip()) from exc

    def click(self, x, y, button=1):
        self._do("mousemove", x, y)
        time.sleep(0.25)
        self._do("mousedown", button)
        time.sleep(0.12)
        self._do("mouseup", button)

    def key(self, name):
        self._do("key", "--", name)

    def type(self, text):
        self._do("type", "--delay", 40, "--", text)

    def shot(self) -> bytes:
        done = subprocess.run(["import", "-window", "root", "png:-"], env=self.env, capture_output=True, timeout=20, check=False)
        if done.returncode:
            raise ScreenError(done.stderr.decode(errors="replace").strip())
        return done.stdout

    def close(self):
        self.process.terminate()
        try:
            self.process.wait(3)
        except subprocess.TimeoutExpired:
            self.process.kill()
