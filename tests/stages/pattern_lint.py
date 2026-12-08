"""Checks over the source text of rule patterns, shared by the tests of every rule stage.

`conversion_violations` reports which of the conversion rules for adapted gitleaks patterns a pattern
breaks. `lint_violations` reports the constructs that make a pattern's work under Python `re` grow
faster than linearly: `.*`, `.+`, a lazy quantifier, and a repeated group that holds an unbounded
quantifier. Both read the pattern text; neither uses a private module of `re`.
"""

import re
from dataclasses import dataclass

_COUNT = re.compile(r'\{(\d+)(?:(,)(\d*))?\}')
_GROUP_PREFIX = re.compile(r'\(\?(?:[:=!]|<[=!]|[a-zA-Z-]+:|P<\w+>)')
_POSIX_CLASS = re.compile(r'\[:[a-z]+:\]')
_SOURCE_TERMINATOR = re.compile(r"""\(\?[:=]\[(?:\\x60|`)'"\\s;\]\|\\\\\[nr\]\|(?:\$|\\[zZ])\)$""")


@dataclass(frozen=True, slots=True)
class Token:
    """One syntactic piece of a pattern.

    Attributes:
        kind: `escape`, `class`, `flags`, `open`, `close`, `quantifier`, `char`, or `end` past the last piece.
        text: The source text of the piece.
        start: Its offset in the pattern.
    """

    kind: str
    text: str
    start: int


def _class_end(pattern: str, start: int) -> int:
    end = start + 1
    if pattern[end : end + 1] == '^':
        end += 1
    if pattern[end : end + 1] == ']':
        end += 1
    while pattern[end] != ']':
        end += 2 if pattern[end] == '\\' else 1
    return end + 1


def tokenize(pattern: str) -> list[Token]:
    """Split a pattern into its syntactic pieces.

    Args:
        pattern: A pattern in Python `re` syntax.

    Returns:
        The pieces, left to right.
    """
    tokens: list[Token] = []
    at = 0
    while at < len(pattern):
        character = pattern[at]
        if character == '\\':
            tokens.append(Token('escape', pattern[at : at + 2], at))
            at += 2
        elif character == '[':
            end = _class_end(pattern, at)
            tokens.append(Token('class', pattern[at:end], at))
            at = end
        elif pattern.startswith('(?i)', at):
            tokens.append(Token('flags', '(?i)', at))
            at += 4
        elif character == '(':
            prefix = _GROUP_PREFIX.match(pattern, at)
            end = prefix.end() if prefix else at + 1
            tokens.append(Token('open', pattern[at:end], at))
            at = end
        elif character == ')':
            tokens.append(Token('close', ')', at))
            at += 1
        elif character in '*+?':
            tokens.append(Token('quantifier', character, at))
            at += 1
        elif count := _COUNT.match(pattern, at):
            tokens.append(Token('quantifier', count.group(), at))
            at = count.end()
        else:
            tokens.append(Token('char', character, at))
            at += 1
    return tokens


def conversion_violations(pattern: str) -> set[int]:
    """Report which source-text conversion rules a pattern breaks.

    Rule 1: a `(?i)` stands anywhere but at the start. Rule 2: `\\z`, or `$` outside a class. Rule 3: a
    POSIX class. Rule 4: `\\b` outside a class. Rule 5: the pattern still ends in the terminator group
    of its source, as a consuming group or as a lookahead. That the character after a token stays out
    of the match, and rules 6 and 7, concern matching and compiling, which the tests check by running
    the patterns.

    Args:
        pattern: The pattern to check.

    Returns:
        The numbers of the broken rules.
    """
    broken: set[int] = set()
    if _SOURCE_TERMINATOR.search(pattern):
        broken.add(5)
    for token in tokenize(pattern):
        if token.kind == 'flags' and token.start > 0:
            broken.add(1)
        if (token.kind, token.text) in {('escape', '\\z'), ('char', '$')}:
            broken.add(2)
        if token.kind == 'class' and _POSIX_CLASS.search(token.text):
            broken.add(3)
        if (token.kind, token.text) == ('escape', '\\b'):
            broken.add(4)
    return broken


def _unbounded(quantifier: str) -> bool:
    if quantifier in {'*', '+'}:
        return True
    count = _COUNT.fullmatch(quantifier)
    return count is not None and count.group(2) is not None and not count.group(3)


def _repeats(quantifier: str) -> bool:
    count = _COUNT.fullmatch(quantifier)
    if count is None:
        return quantifier in {'*', '+'}
    most = count.group(3) if count.group(2) is not None else count.group(1)
    return not most or int(most) > 1


def lint_violations(pattern: str) -> list[str]:
    """Report the constructs of a pattern whose matching work can grow faster than linearly.

    Args:
        pattern: The pattern to check.

    Returns:
        One message per construct found: `.*` or `.+`, a lazy quantifier, or a group that holds an
        unbounded quantifier and is itself repeated. An optional group is no repetition.
    """
    tokens = tokenize(pattern)
    found: list[str] = []
    opened: list[int] = []
    for index, token in enumerate(tokens):
        following = tokens[index + 1] if index + 1 < len(tokens) else Token('end', '', len(pattern))
        if (token.kind, token.text) == ('char', '.') and following.text in {'*', '+'}:
            found.append(f'unbounded dot at {token.start}')
        if token.kind == 'quantifier' and token.text != '?' and (following.kind, following.text) == ('quantifier', '?'):
            found.append(f'lazy quantifier at {token.start}')
        if token.kind in {'open', 'flags'} and token.text != '(?i)':
            opened.append(index)
        if token.kind == 'close' and opened:
            first = opened.pop()
            inner = tokens[first + 1 : index]
            holds_unbounded = any(piece.kind == 'quantifier' and _unbounded(piece.text) for piece in inner)
            if holds_unbounded and following.kind == 'quantifier' and _repeats(following.text):
                found.append(f'repeated group with an unbounded quantifier at {tokens[first].start}')
    return found
