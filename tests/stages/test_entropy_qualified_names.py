"""Tests of the qualified class name, which the entropy rule leaves as a whole value.

The name is two or more package names of lowercase ASCII letters, digits and `_` that open with a letter, joined by
single dots, then a dot and a class name in Pascal case of ASCII letters and digits with at least half its characters
lowercase and no digit right before a lowercase letter outside a version. Every name here is made up.
"""

import pytest

from secret_redactor import Kind
from secret_redactor.stages import Entropy
from secret_redactor.stages._harmless import is_harmless

N = 'io.northwind.codec.Http2FrameCodecFactory'
"""A made-up qualified class name."""


def found(text: str) -> list[str]:
    spans = Entropy().detect(text)
    assert all(span.kind == Kind.SECRET for span in spans)
    return [text[span.start : span.end] for span in spans]


def harmless(value: str) -> bool:
    return is_harmless(value, 0, len(value))


@pytest.mark.parametrize(
    'value',
    [
        'io.northwind.CodecRegistryFactory2',
        'io.northwind.codec.http2.Http2FrameCodec',
        N,
        'io.northwind.codec.ABCDEFGHabcdefgh',
        'io.northwind.codec.Cartv1beta2ItemAddRequest',
        'io.north_wind9.codec.Http2FrameCodecFactory',
    ],
)
def test_a_qualified_class_name_is_harmless(value: str) -> None:
    assert harmless(value)


OUTSIDE = (
    'northwind.CodecRegistryFactoryBuilder2',
    'io.2northwind.codec.Http2FrameCodecFactory',
    'io._northwind.codec.Http2FrameCodecFactory',
    'io.northWind.codec.Http2FrameCodecFactory',
    'io..northwind.codec.Http2FrameCodecFactory',
    'io.northwind.codec.Http2faFrameCodecFactory',
    'io.northwind.codec.Cartv2xItemAddRequestBuilder',
    'io.northwind.codec.Http2FrameCodec$Builder7',
    'io.northwind.payments.Pay3dsChallengeHandler',
)
"""Values just outside the shape: one package name, a package name opening with a digit or `_`, holding a capital or
empty, a digit before a lowercase letter outside a version, an inner class written with `$`."""


@pytest.mark.parametrize(
    'value',
    [
        *OUTSIDE,
        'io.northwind.codec.ABCDEFGHIabcdefgh',
        'io.northwind.codec.http2framecodecfactory9',
        'io.northwind.codec.Http2_FrameCodecFactory',
    ],
)
def test_a_value_outside_the_shape_is_not_harmless(value: str) -> None:
    assert not harmless(value)


@pytest.mark.parametrize(
    'text',
    [
        f'The handler is {N}.',
        f'see `{N}` now',
        f'handler={N}',
        'The handler io.northwind.codec.Cartv1beta2ItemAddRequest failed',
        'The handler io.north_wind9.codec.Http2FrameCodecFactory failed',
    ],
)
def test_a_qualified_class_name_in_text_is_left(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize('value', OUTSIDE)
def test_a_value_outside_the_shape_is_reported_as_before(value: str) -> None:
    assert found(f'The handler {value} failed') == [value]
