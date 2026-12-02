"""Presentation only: keep persisted Unicode logical and shape CLI output."""
import builtins
import os
from pathlib import Path
import sys

MODE = 'logical'


def configure(mode=None):
    global MODE
    MODE = mode or os.environ.get('POOLBRIDGE_TEXT_MODE') or ('visual' if sys.stdout.isatty() else 'logical')
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8', errors='replace')


def display(value):
    text = str(value)
    if MODE == 'ascii':
        return text.encode('ascii', 'backslashreplace').decode('ascii')
    if MODE != 'visual' or not any('\u0600' <= c <= '\u06ff' for c in text):
        return text
    vendor = str(Path(__file__).parent/'vendor')
    if vendor not in sys.path: sys.path.insert(0, vendor)
    import arabic_reshaper
    from bidi.algorithm import get_display
    # Older pure-Python UBA does not handle Unicode isolate controls.
    text = text.translate(dict.fromkeys(range(0x2066, 0x206a)))
    return '\n'.join(get_display(arabic_reshaper.reshape(line), base_dir='L') for line in text.split('\n'))


def print(*values, **kwargs):
    builtins.print(*(display(v) for v in values), **kwargs)
