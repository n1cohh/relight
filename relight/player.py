"""Press a game's buttons from a list of steps, so that a question can be asked again and again.

    wait 4          seconds
    click 336 236   a point on the game's screen
    key Return      one key
    type hello      some text
"""

from __future__ import annotations

import time


class StepError(ValueError):
    pass


def parse(steps):
    out = []
    for step in steps:
        word, _, rest = step.strip().partition(" ")
        rest = rest.strip()
        try:
            if word == "wait":
                out.append(("wait", float(rest)))
            elif word == "click":
                x, y = rest.replace(",", " ").split()
                out.append(("click", int(x), int(y)))
            elif word in ("key", "type") and rest:
                out.append((word, rest))
            else:
                raise ValueError
        except ValueError:
            raise StepError(f"cannot read the step {step!r}: use wait, click, key or type") from None
    return out


def play(lab, steps):
    for word, *args in steps:
        if word == "wait":
            time.sleep(args[0])
        elif lab.screen is None:
            raise StepError(f"{word} needs a screen: add --screen")
        elif word == "click":
            lab.screen.click(*args)
        elif word == "key":
            lab.screen.key(*args)
        else:
            lab.screen.type(*args)
