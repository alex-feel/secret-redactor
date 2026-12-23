"""Acceptance: a comma list of settings that opens with a word without a dot is read setting by setting.

A host or word without a dot and without a port, followed by a `,` and an option StackExchange.Redis
documents, opens the Redis client form at the start of a token, or after `=` when the name before
that `=` starts its token. Inside that token each `,` before a `name=` starts the next setting, so
only the password is replaced and the host, a user name and the other options stay readable. Every
value is made up and built from parts at run time.
"""

from pathlib import Path

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules
from tests.helpers import check_redaction

PH = '[redacted ' + 'password 1]'
RANDOM = 'Rt5Gh8' + 'Jk2Lm4'
WORD = 'mari' + 'gold'
BLUEBIRD = 'blue' + 'bird'
SUNFLOWER = 'sun' + 'flower'
MOUNT = 'mount -t cifs //files.example.com/share /mnt -o username=svc,password='
FSTAB = '//nas/share /mnt/nas cifs username=bob,password='


def redacts_to(text: str, expected: str) -> None:
    redactor = Redactor(default_rules())

    redaction = redactor.redact_with_findings(text)

    assert redaction.text == expected
    assert redactor.redact(redaction.text) == redaction.text
    check_redaction(text, redaction)


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        pytest.param(
            'Redis=redis,password=' + RANDOM + ',abortConnect=false',
            'Redis=redis,password=' + PH + ',abortConnect=false',
            id='assigned service name',
        ),
        pytest.param('redis,password=' + WORD + ',ssl=true', 'redis,password=' + PH + ',ssl=true', id='word password'),
        pytest.param('user=admin,password=' + WORD, 'user=admin,password=' + PH, id='user name before a word password'),
        pytest.param(MOUNT + RANDOM + ',uid=1000', MOUNT + PH + ',uid=1000', id='mount options'),
        pytest.param(
            '-o username=svc,password=' + BLUEBIRD + ',vers=3.0',
            '-o username=svc,password=' + PH + ',vers=3.0',
            id='mount options with a word password',
        ),
        pytest.param(FSTAB + SUNFLOWER + ',iocharset=utf8 0 0', FSTAB + PH + ',iocharset=utf8 0 0', id='fstab line'),
        pytest.param(
            '{"Redis": "redis,password=' + RANDOM + ',ssl=true"}',
            '{"Redis": "redis,password=' + PH + ',ssl=true"}',
            id='json string value',
        ),
        pytest.param(
            'redis,sentinelPassword=' + RANDOM + ',serviceName=mymaster',
            'redis,sentinelPassword=' + PH + ',serviceName=mymaster',
            id='sentinel password',
        ),
    ],
)
def test_only_the_password_of_a_comma_setting_list_is_replaced(text: str, expected: str) -> None:
    redacts_to(text, expected)


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        pytest.param('redis,password=' + RANDOM + ', region=eu1', 'redis,password=' + PH + ', region=eu1', id='random'),
        pytest.param('redis,password=' + WORD + ', region=eu1', 'redis,password=' + PH + ', region=eu1', id='word'),
        pytest.param(
            'user=admin,password=' + WORD + ', region=eu1',
            'user=admin,password=' + PH + ', region=eu1',
            id='user name before a word password',
        ),
        pytest.param(
            'Redis=redis,password=' + RANDOM + ', abortConnect=false',
            'Redis=redis,password=' + PH + ', abortConnect=false',
            id='assigned service name',
        ),
        pytest.param(
            '-o username=svc,password=' + WORD + ', vers=3.0',
            '-o username=svc,password=' + PH + ', vers=3.0',
            id='mount options',
        ),
    ],
)
def test_a_comma_before_a_blank_and_the_next_assignment_ends_the_password_of_a_setting_list(text: str, expected: str) -> None:
    redacts_to(text, expected)


def test_a_password_after_the_first_item_of_a_token_is_a_credential_position() -> None:
    text = 'retry=3,password=' + RANDOM

    redaction = Redactor(default_rules()).redact_with_findings(text)

    assert redaction.text == 'retry=3,password=' + PH
    assert [text[finding.start : finding.end] for finding in redaction.findings] == [RANDOM]
    assert 'url-credentials' in redaction.findings[0].stages


@pytest.mark.parametrize(
    'text',
    [
        pytest.param('-o username=svc,password=${CIFS_PASSWORD},uid=1000', id='reference'),
        pytest.param('-o username=svc,password=******,uid=1000', id='mask'),
        pytest.param('-o username=svc,password=<password>,vers=3.0', id='angle-bracket stand-in'),
        pytest.param('-o username=svc,password=,uid=1000', id='empty password'),
        pytest.param('redis,ssl=true,abortConnect=false,connectTimeout=5000', id='options without a password'),
        pytest.param('redis0,abortConnect=false,connectRetry=3', id='options after a host with a digit'),
    ],
)
def test_a_list_without_a_secret_stays_as_written(text: str) -> None:
    redacts_to(text, text)


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        pytest.param(
            'ConnectionStrings:Redis=redis,password=' + RANDOM + ',ssl=true',
            'ConnectionStrings:' + PH,
            id='name holding a colon',
        ),
        pytest.param('mode=fast,retry=3,password=' + RANDOM, 'mode=' + PH, id='item inside a list'),
        pytest.param('_redis,password=' + RANDOM + ',ssl=true', PH, id='leading underscore'),
        pytest.param(
            '-o username=svc,domain=corp,password=' + RANDOM + ',uid=1000',
            '-o username=' + PH,
            id='first value before a name that is no redis option',
        ),
    ],
)
def test_a_list_that_opens_no_form_is_replaced_as_one_value(text: str, expected: str) -> None:
    redacts_to(text, expected)


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        pytest.param(
            'cache.example.net,password=' + WORD + ',ssl=true',
            'cache.example.net,password=' + PH + ',ssl=true',
            id='dotted host',
        ),
        pytest.param('tags=a,ssl=True', 'tags=a,ssl=True', id='one-letter tag'),
    ],
)
def test_a_dotted_host_or_a_one_letter_value_before_an_option_opens_the_form(text: str, expected: str) -> None:
    redacts_to(text, expected)


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        pytest.param('token=' + 'Ab3' + 'd,version=2', 'token=' + 'Ab3' + 'd,version=2', id='short token'),
        pytest.param('secret=' + WORD + ',name=deploy', 'secret=' + WORD + ',name=deploy', id='word secret'),
        pytest.param(
            'redis,password=' + 'Ab3d' + 'Q9' + ',name=x9Lm2' + ',ssl=true',
            'redis,password=' + PH + ',name=x9Lm2,ssl=true',
            id='password holding a comma and a name',
        ),
        pytest.param(
            'redis,password={' + 'Fy6q' + ';Gz=' + 'Hk3w' + '},ssl=true',
            'redis,password=' + PH + ';Gz=' + 'Hk3w' + '},ssl=true',
            id='braced password before a comma',
        ),
    ],
)
def test_a_value_before_a_comma_and_an_option_is_read_as_written_alone(text: str, expected: str) -> None:
    """A value before `,<option>=` in such a list ends at the `,` and is read as it would be read written alone.

    A value under six characters or a plain word under a name that names a secret stays as written, as
    it does alone; a password that holds a `,` and a `name=` is found only up to that `,`; a braced
    password whose `}` is followed by a `,` keeps only its first part, as after a dotted host.
    """
    redacts_to(text, expected)


def test_a_user_name_equal_to_the_password_is_replaced_as_its_copy() -> None:
    """The password of the list is a found value, and every copy of a found value is replaced with it."""
    redacts_to('user=admin,password=' + 'ad' + 'min', 'user=' + PH + ',password=' + PH)


@pytest.mark.model
@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        pytest.param(
            'Redis=redis,password=' + RANDOM + ',abortConnect=false',
            'Redis=redis,password=' + PH + ',abortConnect=false',
            id='assigned service name',
        ),
        pytest.param(
            'redis,ssl=true,abortConnect=false,connectTimeout=5000',
            'redis,ssl=true,abortConnect=false,connectTimeout=5000',
            id='options without a password',
        ),
    ],
)
def test_the_default_pipeline_reads_a_comma_setting_list_setting_by_setting(text: str, expected: str, model_dir: Path) -> None:
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)
        again = redactor.redact(redaction.text)

    assert redaction.text == expected
    assert again == redaction.text
