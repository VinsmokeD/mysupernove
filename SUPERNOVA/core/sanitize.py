"""
Helpers for handling text that comes from scanned hosts.

Banners and HTTP headers are written by whoever runs the remote service, so
they are untrusted. A hostile service can put terminal escape sequences in a
banner (to hide lines, fake output or change the window title) or send a huge
blob. Everything that came off the wire goes through clean_text() before it is
printed or stored in the report.
"""
import re

# C0 control characters (except tab), DEL and C1 control characters.
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")

DEFAULT_MAX_LEN = 200


def clean_text(value, max_len=DEFAULT_MAX_LEN):
    """
    Returns a single-line, printable, length-limited version of value.
    Newlines become spaces and other control characters are replaced with '?'.
    """
    if value is None:
        return ""
    text = str(value).replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    text = _CONTROL_CHARS.sub("?", text).strip()
    if max_len and len(text) > max_len:
        text = text[:max_len] + "..."
    return text
