"""How the text-view tests read a text: the placeholder they use and the texts of intervals."""

from secret_redactor._intervals import Interval

PLACEHOLDER = '[redacted password 1]'


def texts(text: str, intervals: list[Interval] | tuple[Interval, ...]) -> list[str]:
    return [text[start:end] for start, end in intervals]


def interval_of(text: str, part: str, occurrence: int = 0) -> Interval:
    start = -1
    for _ in range(occurrence + 1):
        start = text.index(part, start + 1)
    return start, start + len(part)
