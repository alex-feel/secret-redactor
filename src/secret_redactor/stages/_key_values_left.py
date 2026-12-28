"""Values under a name that names a secret only through the word `key` that are no secret by their form.

A setting name or a naming-word form that holds `key` and none of the fragments `pass`, `pwd`, `token`
and `secret` names a secret only through that word (`is_key_name`, `is_key_form`), as `api_key`,
`privateKey` and the bare `key` do. Under such a name people also write what names a key that is no
secret: a keyboard shortcut, the key of a list item in a user interface, or the type of the setting.
`KeyValues` and `Keywords` leave such a value as written (`LeftKeyValues`).
"""

import re
from collections.abc import Iterable

__all__ = ['LeftKeyValues', 'is_key_form', 'is_key_name']

_SECRET_FRAGMENTS = ('pass', 'pwd', 'token', 'secret')
"""The fragments of a name that name a secret by another word than `key`."""
_CLOSERS = ',;)]}'
"""The closing marks a value end keeps glued to a value, set aside before a value is judged."""
_ENDS = ',;'
"""The marks that end an entry of a list or a member of a type, one of which a type word is also judged without."""


def is_key_name(components: list[str]) -> bool:
    """Tell whether a setting name, split into its components, names a secret only through `key`.

    Args:
        components: The lowercase components of the name.

    Returns:
        Whether one component ends in `key` and none holds a fragment of `_SECRET_FRAGMENTS`.
    """
    return any(component.endswith('key') for component in components) and not any(
        fragment in component for component in components for fragment in _SECRET_FRAGMENTS
    )


def is_key_form(form: str) -> bool:
    """Tell whether a naming-word form names a secret only through `key`, as `key` and `api key` do.

    Args:
        form: The lowercase form.

    Returns:
        Whether the form ends in `key` and holds no fragment of `_SECRET_FRAGMENTS`.
    """
    return form.endswith('key') and not any(fragment in form for fragment in _SECRET_FRAGMENTS)


_MODIFIER = r'(?:ctrl|control|shift|alt|altgr|option|opt|cmd|command|meta|super|win|cmdorctrl|commandorcontrol)'
"""A modifier of a keyboard shortcut, as VS Code key bindings and Electron accelerators write it."""
_KEY = (
    r'(?:f(?:[1-9]|1[0-9]|2[0-4])|enter|return|escape|esc|tab|space|backspace|delete|del|insert|home|end'
    r'|pageup|pagedown|up|down|left|right|arrowup|arrowdown|arrowleft|arrowright|plus|numpad[0-9]'
    r"|[a-z0-9]|[`\-=\[\]\\;',./])"
)
"""A key of a keyboard shortcut: a function key up to F24, a named key, or one letter, digit or mark."""
_SHORTCUT = re.compile(rf'(?:{_MODIFIER}\+){{1,4}}{_KEY}(?: (?:{_MODIFIER}\+){{0,4}}{_KEY})?', re.IGNORECASE)
"""A keyboard shortcut: one to four modifiers each glued to `+`, then a key, and a second keypress after one blank.

VS Code writes a chord as two keypresses separated by a space, and a keypress holds at most the four
modifiers of its platform.
"""
_EXPRESSION = r'[A-Za-z_$][\w$.\[\]()]*'
"""A code expression that reads a value: a name, then names, dots, brackets and parentheses, and no quote."""
_BRACED = re.compile(rf'\{{{_EXPRESSION}\}}(?:/?>\S*|[,;])?')
"""A JSX attribute value: an expression in braces, with a `,` or `;` glued after it, or with the `>` or `/>`
that closes the tag and the element content glued after that."""
_PLACEHOLDER = re.compile(rf'\$\{{{_EXPRESSION}\}}')
"""A placeholder of a template literal: `${`, an expression and `}`."""
_TEMPLATE_TEXT = re.compile(r'`?[a-z_\-:./#]*`?')
"""What a template literal of placeholders and lowercase words holds once its placeholders are taken out."""
_WIDGET_KEY = re.compile(
    r'(?:Key|ValueKey|ObjectKey|UniqueKey|GlobalKey|GlobalObjectKey|LabeledGlobalKey|PageStorageKey)'
    r'(?:<[\w<>, ]*>)?\((?:\'[^\']*\'|"[^"]*"|[a-z_$][\w$.]*|[0-9]+)?\)[,;]?'
)
"""A Flutter widget key: a call of one of the key classes of the framework, with a type argument or none,
and no argument, a quoted string, a number or a name that opens with a lowercase letter, `_` or `$` as its argument."""
_WRAPPER = r'(?:Optional|Option|Array|List|Nullable)'
"""The generic types that wrap a type word: Python's `Optional[ ]`, Rust's `Option< >`, TypeScript's
`Array< >`, Java's and C#'s `List< >` and C#'s `Nullable< >`."""


def _is_key_notation(value: str, *, braced: bool) -> bool:
    """Tell whether a value names a key of a keyboard or the key of an element of a user interface.

    Returns:
        Whether the value is a keyboard shortcut, a JSX attribute expression in braces where
        `braced` says the value follows a glued `=`, a template literal of placeholders and
        lowercase words joined by marks, or a Flutter widget key.
    """
    template = '${' in value and _TEMPLATE_TEXT.fullmatch(_PLACEHOLDER.sub('', value)) is not None
    return bool(
        _SHORTCUT.fullmatch(value) or (braced and _BRACED.fullmatch(value)) or template or _WIDGET_KEY.fullmatch(value)
    )


class LeftKeyValues:
    """The values under a name that names a secret only through `key` that are left as written.

    A value is left when, as written or without the closing marks glued after it, it is the notation
    of a key that is no secret (`_is_key_notation`), or when, as written, without the closing marks
    glued after it or without one final `,` or `;`, it is a type word: one of the given words, in any
    case, alone, with `[]` or `?`, or inside one of the wrapper types of `_WRAPPER`, as in `string;`,
    `None,`, `string[];` or `Optional[str],`.
    """

    __slots__ = ('_types',)

    def __init__(self, type_words: Iterable[str]) -> None:
        """Build the reading.

        Args:
            type_words: The type and literal words, lowercased, such as the `types` of the naming
                words; with none, only the key notations are left.
        """
        words = '|'.join(re.escape(word) for word in sorted(type_words))
        self._types = (
            re.compile(rf'(?:{_WRAPPER}[\[<](?:{words})[\]>]|(?:{words})(?:\[\]|\?)?)', re.IGNORECASE) if words else None
        )

    def leaves(self, text: str, start: int, end: int) -> bool:
        """Tell whether a value under a name that names a secret only through `key` is left as written.

        Args:
            text: The text holding the value.
            start: The offset of the value's first character.
            end: The offset just past the value.

        Returns:
            Whether the value is left.
        """
        value = text[start:end]
        braced = text[start - 1 : start] == '='
        stripped = value.rstrip(_CLOSERS) or value
        if _is_key_notation(value, braced=braced) or _is_key_notation(stripped, braced=braced):
            return True
        types = self._types
        ended = value[:-1] if len(value) > 1 and value[-1] in _ENDS else value
        return types is not None and any(types.fullmatch(core) is not None for core in (value, stripped, ended))
