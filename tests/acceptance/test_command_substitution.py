"""A shell command substitution `$(...)` that closes on its line stands for a value kept elsewhere.

The shell runs the command and puts its output where the value goes, as it puts a variable's content
there for `${NAME}`, so the default rules read such a substitution to its closing parenthesis and
find it inert in every credential position. What the command line holds is still read: a password
of `curl -u`, a header value, a URL password and a named parameter inside the command are found, a
naming word or a pair word inside it marks the value after it, and `Entropy` and `PasswordShapes`
still score its tokens. A nested command, as in `$(echo $(cat f))`, the arithmetic form `$((...))`, a
`$(` that does not close on its line and the backtick form keep their reading. The costs: a secret written as the whole
content of a substitution in a credential position is not reported, and a harmless word with the
shape of a value after a naming word inside the command is replaced, as it is in the same command
written without the substitution.
"""

import random
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import default_rules

SEED = 20261213


def generated_value(length: int = 18) -> str:
    rng = random.Random(SEED)
    return synth.random_string(rng, synth.ALNUM, length) + 'Q7'


def reported(text: str) -> list[str]:
    return [text[finding.start : finding.end] for finding in Redactor(default_rules()).find(text)]


def redacted(text: str) -> str:
    return Redactor(default_rules()).redact(text)


AS_WRITTEN = (
    'curl -X GET -H "Authorization: Bearer $(gcloud auth print-access-token)" https://example.com/v1/projects',
    'APISERVER=$(kubectl config view -o jsonpath="{.clusters[?(@.name==\\"$CLUSTER_NAME\\")].cluster.server}")',
    'PASSWORD=$(cat ~/.pw)',
    'TOKEN=$(gcloud auth print-access-token)',
    'token = $(gcloud auth print-access-token)',
    'password: $(pass show db/prod)',
    'export DB_PASSWORD=$(cat /run/secrets/db_password)',
    'export GITHUB_TOKEN=$(gh auth token)',
    'curl -u admin:$(cat pass.txt) https://example.com/api',
    'Server=db.example.com;Database=app;User Id=app;Password=$(cat /run/secrets/db);',
    'https://api.example.com/v1?token=$(cat token.txt)&page=2',
    'export API_TOKEN=$(cat token.txt); echo $(cat token.txt)',
)
"""Lines with a command substitution in a credential position, as vendor documentation writes them."""


@pytest.mark.parametrize('text', AS_WRITTEN)
def test_a_command_substitution_in_a_credential_position_stays_as_written(text: str) -> None:
    assert reported(text) == []
    assert redacted(text) == text


@pytest.mark.parametrize(
    'text',
    [
        'DB_PASSWORD="$(cat /run/secrets/db_password)"',
        'API_KEY="$(op read op://vault/app/key)"',
        'password: "$(pass show db/prod)"',
        "Authorization: Bearer '$(cat token)'",
    ],
)
def test_a_quoted_command_substitution_stays_as_written(text: str) -> None:
    assert redacted(text) == text


@pytest.mark.parametrize(
    'text',
    [
        'OUT=$(curl -s -u admin:<your password> https://auth.example.com/token)',
        'TOKEN=$(curl -s -u admin:<your password> https://auth.example.com/token)',
        'OUT=$(curl -s -u admin:{{ secrets.password }} https://auth.example.com/token)',
        "OUT=$(curl -s -u admin:os.environ['API_PASSWORD'] https://auth.example.com/token)",
        'OUT=$(curl -s -H "Authorization: Bearer <your token>" https://api.example.com/v1)',
    ],
)
def test_a_stand_in_inside_the_command_is_inert_as_it_is_outside_one(text: str) -> None:
    assert reported(text) == []
    assert redacted(text) == text


@pytest.mark.parametrize(
    'text',
    [
        'export PASSWORD=$(cat /run/secrets/pw).txt',
        'TOKEN=$(gcloud auth print-access-token)/v1',
    ],
)
def test_text_glued_after_the_closing_parenthesis_leaves_the_line_as_written(text: str) -> None:
    assert redacted(text) == text


def test_no_word_of_a_command_substitution_spreads_to_another_line() -> None:
    text = 'mysqldump -u root --password=$(cat mysql_pass.txt) db_name\necho $(cat notes.txt)\ncat notes.txt'

    assert redacted(text) == text


@pytest.mark.parametrize(
    ('template', 'expected'),
    [
        (
            'TOKEN=$(curl -s -u admin:{v} https://auth.example.com/token)',
            'TOKEN=$(curl -s -u admin:[redacted password 1] https://auth.example.com/token)',
        ),
        (
            'RESP=$(curl -s -H "Authorization: Bearer {v}" https://api.example.com/x)',
            'RESP=$(curl -s -H "Authorization: Bearer [redacted token 1]" https://api.example.com/x)',
        ),
        (
            'DB_URL=$(echo postgres://app:{v}@db.example.com/orders)',
            'DB_URL=$(echo postgres://app:[redacted password 1]@db.example.com/orders)',
        ),
        (
            'AUTH=$(echo -n "password={v}" | base64)',
            'AUTH=$(echo -n "password=[redacted password 1]" | base64)',
        ),
    ],
)
def test_a_credential_position_inside_the_command_is_still_read(template: str, expected: str) -> None:
    value = generated_value()

    assert redacted(template.format(v=value)) == expected


def test_a_long_random_token_inside_the_command_is_still_scored() -> None:
    value = generated_value(34)
    text = f'X=$(echo {value})'

    assert reported(text) == [value]
    assert redacted(text) == 'X=$(echo [redacted secret 1])'


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('export TOKEN=$(echo $(cat f))', 'export TOKEN=[redacted token 1] $(cat f))'),
        ('export TOKEN=$((1+2))', 'export TOKEN=[redacted token 1]'),
        ('export PASSWORD=$(cat /run/secrets/pw', 'export PASSWORD=[redacted password 1] /run/secrets/pw'),
        ('export PASSWORD=$(cat /run/secrets/pw\n)', 'export PASSWORD=[redacted password 1] /run/secrets/pw\n)'),
        ('export API_KEY=`cat key.txt`', 'export API_KEY=`[redacted api key 1]`'),
    ],
)
def test_the_nested_arithmetic_unclosed_and_backtick_forms_keep_their_reading(text: str, expected: str) -> None:
    assert redacted(text) == expected


@pytest.mark.parametrize(
    'template', ['DB_PASSWORD={v}', 'Authorization: Bearer {v}', 'curl -u admin:{v} https://api.example.com/v1']
)
@pytest.mark.parametrize('length', [18, 34])
def test_a_secret_written_as_the_whole_content_of_a_substitution_is_not_reported(template: str, length: int) -> None:
    value = generated_value(length)

    assert reported(template.format(v=value)) == [value]
    assert reported(template.format(v=f'$({value})')) == []


@pytest.mark.parametrize(
    'command',
    [
        'docker login -u ci --password {v} registry.example.com',
        'echo the password {v}',
        'echo creds admin:{v}',
        'echo <your user> password {v}',
    ],
)
@pytest.mark.parametrize('length', [18, 34])
def test_a_value_after_a_naming_word_or_a_pair_word_inside_the_command_is_found(command: str, length: int) -> None:
    value = generated_value(length)
    text = f'OUT=$({command.format(v=value)})'
    redactor = Redactor(default_rules())

    assert reported(command.format(v=value)) == [value]
    assert reported(text) == [value]
    assert redactor.redact(redactor.redact(text)) == redactor.redact(text)


@pytest.mark.parametrize(
    'command',
    [
        'vault kv get -field=key secret/app',
        "kubectl get secret default-token -o jsonpath='{.data.token}' | base64 --decode",
        'docker login -u ci --password {v} registry.example.com',
        'curl -s -u admin:{v} https://auth.example.com/token',
    ],
)
def test_a_command_inside_a_substitution_is_read_as_the_same_command_alone(command: str) -> None:
    alone = command.replace('{v}', generated_value())

    assert redacted(f'X=$({alone})') == f'X=$({redacted(alone)})'


def test_a_harmless_word_after_a_naming_word_inside_the_command_is_replaced_as_without_the_substitution() -> None:
    text = 'curl -H "X-Api-Key: $(vault kv get -field=key secret/app2)" https://example.com/v1/x'

    assert redacted('vault kv get -field=key secret/app2') == 'vault kv get -field=key [redacted secret 1]'
    assert redacted(text) == 'curl -H "X-Api-Key: $(vault kv get -field=key [redacted secret 1])" https://example.com/v1/x'


@pytest.mark.model
@pytest.mark.parametrize(
    ('template', 'kept'),
    [
        ('export DB_PASSWORD=$(echo {v})', ['export DB_PASSWORD=$(echo ']),
        (
            'TOKEN=$(curl -s -u admin:{v} https://auth.example.com/token)',
            ['TOKEN=$(curl -s -u admin:', ' https://auth.example.com/token'],
        ),
        (
            'TOKEN=$(vault login -method=userpass username=ci password={v})',
            ['TOKEN=$(vault login -method=userpass username=ci password='],
        ),
    ],
)
def test_the_default_pipeline_keeps_the_closing_parenthesis_and_the_url_path(
    template: str, kept: list[str], model_dir: Path
) -> None:
    value = synth.make_password(random.Random(SEED), 16, alphabet=synth.ALNUM + '!#%*+^~')
    text = template.format(v=value)
    with Redactor.default(model_dir) as redactor:
        first = redactor.redact(text)
        second = redactor.redact(first)

    assert value not in first
    assert first.endswith(')')
    assert first.count('(') == first.count(')')
    assert all(part in first for part in kept)
    assert second == first


def test_a_second_pass_under_the_rules_changes_nothing() -> None:
    value = generated_value()
    lines = [
        *AS_WRITTEN,
        f'TOKEN=$(curl -s -u admin:{value} https://auth.example.com/token)',
        f'X=$(echo {generated_value(34)})',
        f'OUT=$(docker login -u ci --password {value} registry.example.com)',
        f'X=$(echo the password {value})',
        f'X=$(echo creds admin:{value})',
        'curl -H "X-Api-Key: $(vault kv get -field=key secret/app)" https://example.com/v1/x',
        'export TOKEN=$(echo $(cat f))',
        'export TOKEN=$((1+2))',
        'export PASSWORD=$(cat /run/secrets/pw',
        'export API_KEY=`cat key.txt`',
    ]
    redactor = Redactor(default_rules())
    first = redactor.redact('\n'.join(lines))

    assert '[redacted' in first
    assert redactor.redact(first) == first
