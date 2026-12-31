"""Tests of the shared value-shape test on shell command lines."""

import pytest

from secret_redactor.stages._inert import DEFAULT_INERT_VALUES
from secret_redactor.stages._text import TextView
from secret_redactor.stages._value_shapes import has_value_shape
from secret_redactor.stages._written_forms import builtin_written_forms


def shaped(value: str) -> bool:
    """Return the verdict of both readings of the test, after asserting that they agree."""
    view = TextView(value)
    by_view = view.is_value_shaped(0, len(value), min_length=1, forms=builtin_written_forms())
    by_function = has_value_shape(
        value, 0, len(value), min_length=1, forms=builtin_written_forms(), inert=DEFAULT_INERT_VALUES
    )
    assert by_view is by_function, value
    return by_function


@pytest.mark.parametrize(
    'value',
    [
        'du -sh /data /backup',
        'ls -la /var/log /opt',
        'df -h / /tmp /workspace',
        'cat ~/.bashrc',
        'cd ../build',
        'get -v /api/v1/widgets',
        'getent /etc/hosts',
        'tail -n 50 /a',
        'du -sh',
        'du --max-depth=1 /srv',
        'blue -moon /rising',
    ],
)
def test_a_shell_command_line_fails(value: str) -> None:
    assert not shaped(value)


@pytest.mark.parametrize(
    'value',
    [
        'kill -9 1234',
        'git status --short',
        'Cat ~/.bashrc',
        'make build -j8',
        'get /api/v1/widgets',
        'head /x',
        'post /x',
        'put /x',
        'patch /x',
        'delete /x',
        'options /x',
    ],
)
def test_a_value_that_is_no_command_line_keeps_its_shape(value: str) -> None:
    assert shaped(value)
