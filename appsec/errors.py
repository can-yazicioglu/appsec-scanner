"""Errors whose message the CLI can show as it is."""

import re
from difflib import get_close_matches

# The shape of a field name that a message may quote. Names come from the user's own files,
# but a mistake can put a value, such as a token or a hostname, where a name belongs.
SHOWN_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}")


class InputError(ValueError):
    """What appsec was asked to do cannot be done as given, such as an invalid setting.

    The message is fixed text that names options, configuration fields, environment
    variables and paths the user gave, and never a configured value, which can be a
    secret. The CLI prints it as it is, while the message of another error can quote input.
    """


def within(value, lowest, highest):
    """Whether lowest <= value <= highest, and False for a value that cannot be compared."""
    try:
        return lowest <= value <= highest
    except TypeError:
        # A value that is not a number, such as text.
        return False


def unknown_field(kind, name, known):
    """Return the InputError for a field that a kind of configuration object does not have.

    The field is named only when it has the shape of a name and looks like a misspelling
    of a known field, which the message suggests. Otherwise it lists the known fields.
    """
    closest = []
    if isinstance(name, str) and SHOWN_NAME.fullmatch(name):
        # Only a near match counts, so that allow-host, say, does not suggest allow_post.
        closest = get_close_matches(name, sorted(known), n=1, cutoff=0.85)
    if closest:
        return InputError(f"Unknown {kind} field {name}. Did you mean {closest[0]}?")
    return InputError(f"The {kind} has a field that is not one of {', '.join(sorted(known))}")
