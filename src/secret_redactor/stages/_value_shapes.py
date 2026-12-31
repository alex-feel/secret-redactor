"""What a value looks like.

`has_value_shape` is the shared value-shape test every rule applies to a value apart from where it stands;
`shannon_entropy` scores a value's character distribution; `holds_unspaced_letter` tells whether a stretch
holds a letter of a script written without blanks between words. Every function reads plain text and
offsets into it.
"""

import math
import re
from collections import Counter

from secret_redactor.stages._code_values import is_code_call
from secret_redactor.stages._code_values import is_query_clause
from secret_redactor.stages._command_lines import HTTP_METHODS
from secret_redactor.stages._command_lines import is_command_line
from secret_redactor.stages._inert import InertValues
from secret_redactor.stages._name_values import is_name
from secret_redactor.stages._paths import is_path
from secret_redactor.stages._paths import is_relative_file_path
from secret_redactor.stages._paths import is_template_path
from secret_redactor.stages._prompts import is_prompt
from secret_redactor.stages._scopes import is_scope
from secret_redactor.stages._technical_values import is_column_definition
from secret_redactor.stages._technical_values import is_http_status
from secret_redactor.stages._urls import starts_url
from secret_redactor.stages._written_forms import WrittenForms
from secret_redactor.stages._written_forms import is_claim_pair

_FLAG = re.compile(r'--?[A-Za-z](?:[A-Za-z]|-(?=[A-Za-z]))*(?:=|\Z)', re.ASCII)
"""A command-line flag: `-` or `--`, then letters joined by single `-`, then `=` or the end of the value."""
_METHOD = re.compile(f'(?:{"|".join(HTTP_METHODS)}) ', re.ASCII)
"""An HTTP method word in capitals and the one space after it, as API documentation writes it before a path."""


_UNSPACED_SCRIPTS = re.compile(
    '[\u0e00-\u0eff\u0f00-\u0fff\u1000-\u109f\u1780-\u17ff\u3040-\u30ff\u31f0-\u31ff\u3400-\u4dbf'
    '\u4e00-\u9fff\uac00-\ud7af\uf900-\ufaff\uff66-\uff9f\U00020000-\U0003134f]'
)
"""The characters of the scripts that write no blank between words or glue a particle to the word before it:
Thai, Lao, Tibetan, Myanmar, Khmer, Japanese kana, Chinese characters and Korean syllables."""


def holds_unspaced_letter(text: str, start: int, end: int) -> bool:
    """Tell whether a stretch of text holds a letter of a script written without blanks between words.

    The scripts are those of `_UNSPACED_SCRIPTS`; a character in their ranges counts only when it is a
    letter, so a digit or a mark of such a script, such as the Japanese middle dot, does not.

    Returns:
        Whether the stretch holds such a letter.
    """
    return any(character.isalpha() for character in _UNSPACED_SCRIPTS.findall(text, start, end))


def _is_method_and_path(text: str, start: int, end: int) -> bool:
    """Tell whether a value is an HTTP method word, one space and a path, as API documentation names an endpoint.

    The method is `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` or `OPTIONS` in capitals, and the
    rest after its one space is a path by `is_path` or a path whose segments may also be template
    parameters in braces by `is_template_path`, so `POST /api/v1/items` and
    `GET /api/{tenantId}/tokens` are such values, while a lowercase method, a second space, a URL
    after the method, a path with a query, a template glued to other characters, such as
    `v{version}`, and braces that hold another mark, such as `{id:int}`, are not.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the whole value is a method word, one space and a path.
    """
    method = _METHOD.match(text, start, end)
    return method is not None and (is_path(text, method.end(), end) or is_template_path(text, method.end(), end))


def shannon_entropy(value: str) -> float:
    """Return the Shannon entropy of a value in bits per character.

    Args:
        value: The value to score.

    Returns:
        The entropy of the value's character distribution; 0.0 for an empty value.
    """
    if not value:
        return 0.0
    length = len(value)
    return -sum(count / length * math.log2(count / length) for count in Counter(value).values())


def has_value_shape(
    text: str,
    start: int,
    end: int,
    *,
    min_length: int,
    forms: WrittenForms,
    inert: InertValues,
    inert_end: int | None = None,
) -> bool:
    """Tell whether a value has the shape of a secret, by every clause of the shared value-shape test.

    A stage that judges what is harmless reads the values a rule would report beside a
    placeholder too, so it tests the shape of a value apart from where it stands.

    A value is rejected when it is shorter than `min_length`, is inert (`inert`), also once a run of
    `,`, `;`, `)`, `]`, `}`, `.` and `:` glued after it is set aside (`InertValues.is_inert_before_marks`,
    which reads the whole value, not only up to `inert_end`), is a CLI flag
    (`-` or `--`, then letters joined by `-`, with an optional `=value`), is a path (`is_path`: a
    POSIX path that starts with `/`, `./`, `../` or `~/`, or a Windows drive path), is an HTTP method
    word in capitals, one space and such a path or a path whose segments may be template parameters
    in braces, as in `POST /api/v1/items` or `GET /api/{tenantId}/tokens`, is a relative path to a
    file whose parts are written as words (`is_relative_file_path`), as `config/keys/server.pem`,
    while a relative path of lowercase parts, with or without an extension, is also a store
    location (below), is a query clause (`is_query_clause`), as `partition = 3 AND NOT enabled`, is a code call
    (`is_code_call`), as `get_token()` or the piece `uuid_in(md5(random()::text` a value end cuts, is a
    shell command line (`is_command_line`), as `du -sh /data /backup` or `cat ~/.bashrc`, is
    an HTTP status code and the reason phrase registered for it or an earlier phrase of the HTTP
    specifications (`is_http_status`), as `401 Unauthorized`, is an SQL column definition
    (`is_column_definition`), as `api_key VARCHAR(255) NOT NULL`, is a URL, is a name (`is_name`): a
    value made only of letters joined by `-`, `_` or `.`; the same with a run of `,`, `;`, `)`, `]`
    and `}` glued after it, when the name holds `-`, `_` or `.`, as `settings.SECRET_KEY,`; or a
    value whose parts between dots open or end with `_` or join letters with `__`, with or without
    such a run, as `self._token`, `__API_KEY__` or `self._password;`, or is a quoted prompt
    (`is_prompt`): words of letters joined by single blanks that end in a colon and a blank, between
    two equal quotes or backticks, as the `Password: ` of `input("Password: ")`. A permission scope
    with an access word (`is_scope`), as `read:org` or `chat:write`, is rejected as well. Last come
    the written forms of `forms` (`WrittenForms.is_form`), none of them longer than its
    `max_form_length`: a key template (`is_key_template`), placeholders and lowercase words joined
    by single marks with at least one placeholder, as `user:{id}:lock`; an interface label
    (`is_interface_label`), `min_label_words` to `max_label_words` words of letters joined by single
    blanks, one of them a one-word naming form of the calling stage, with one optional end mark, as
    `Enter new password`; a generic cast (`is_type_cast`), as `(List<String>)`; and a store
    location (`is_store_location`), two or more parts of ASCII lowercase letters joined by single
    `/` with an optional `#field`, as `secret/data/app#field` or `application/json`. After them,
    a value is rejected that is a claim pair (`is_claim_pair`): a lowercase ASCII name that holds
    none of the eight secret fragments, `=` and letters of any alphabet joined by single `-`, `_`
    or `.`, as `grant_type=client_credentials`, with no length bound. The flag and path clauses test the whole value,
    never its first character alone, because a generated password may start with `-` or `/`.
    Every clause but the prompt clause reads only the given range, and the prompt clause reads the
    character before the range and the one at its end as well, the quotes a prompt stands between;
    every clause but the method clause when the rest after the method word starts with `/` and is
    no path by `is_path`, the relative-path clause, the query clause, the code call, the command
    line, the status line, the column definition, the name clause, the scope and the written forms, which read the
    whole range up to their form bound, stops at the first character that settles it.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.
        min_length: The shortest value the rule accepts.
        forms: The written forms of the calling stage, with its label words and bounds.
        inert: The inert test of the calling stage, with its mark kind words (`InertValues`).
        inert_end: Where the inert clause stops reading, when not at `end`: a value read after
            a separator or under a setting name is judged inert without its sentence tail,
            unless it is assigned with `=` or `:=` (`named_value_ends`), while every other
            clause reads it to `end`.

    Returns:
        Whether the value passes every clause.
    """
    return not (
        end - start < min_length
        or inert.is_inert(text, start, end if inert_end is None else inert_end)
        or inert.is_inert_before_marks(text, start, end)
        or _FLAG.match(text, start, end) is not None
        or is_path(text, start, end)
        or is_relative_file_path(text, start, end)
        or _is_method_and_path(text, start, end)
        or is_query_clause(text, start, end)
        or is_code_call(text, start, end)
        or is_command_line(text, start, end)
        or is_http_status(text, start, end)
        or is_column_definition(text, start, end)
        or starts_url(text, start, end)
        or is_name(text, start, end)
        or is_scope(text, start, end)
        or is_prompt(text, start, end)
        or forms.is_form(text, start, end)
        or is_claim_pair(text, start, end)
    )
