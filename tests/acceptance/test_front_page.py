"""The README opens with the logo, links to pages that exist, and its Python examples run as written.

The examples write `...` for every secret value and name the model directory `models/pii-large`. The
test runs them in order in one namespace, with the test model directory in place of that name and a
generated password in place of each `...`, and checks the text each example leaves in `clean`.
"""

import random
import re
import statistics
import subprocess
import sys
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor import RedactorClosedError

ROOT = Path(__file__).resolve().parents[2]
README = ROOT / 'README.md'
SECURITY = ROOT / 'SECURITY.md'
IMAGES = ROOT / '.github' / 'images'
RAW = 'https://raw.githubusercontent.com/alex-feel/secret-redactor/main/.github/images'
BLOB = 'https://github.com/alex-feel/secret-redactor/blob/main/'
"""The address of the repository root on the default branch, which the README puts before every file it links."""
LOGO = IMAGES / 'banner.svg'
LOGO_BLOCK = f'<h1 align="center">\n  <img alt="Secret Redactor" src="{RAW}/banner.svg" width="600">\n</h1>\n'
IMAGE_ADDRESS = re.compile(r'<img\b[^>]*\bsrc="([^"]+)"')
SCHEME_SWITCHES = ('<picture', '<source', 'prefers-color-scheme', '#gh-light-mode-only', '#gh-dark-mode-only')
"""What makes a page choose between images by a color scheme."""
SVG = '{http://www.w3.org/2000/svg}'
SVG_ROOT = f'{SVG}svg'
PLATE_FILL = '#FFFFFF'
"""The white of the plate behind the logo, on which its dark lettering reads on every page."""
READABLE_CONTRAST = 4.5
"""The contrast ratio WCAG 2 asks of text against its background."""
PLACEMENT = re.compile(r'translate\(([\d.]+) ([\d.]+)\) scale\(([\d.]+)\)')
CONTENT_SHIFT = re.compile(r'translate\(([\d.]+) ([\d.]+)\)')
"""How the group that holds the bars and the lettering is moved from the corner of the plate."""
NUMBER = re.compile(r'-?\d+(?:\.\d+)?')
DOCUMENTED_MODEL_DIR = 'models/pii-large'
FENCE = re.compile(r'^```(\w*)\n(.*?)^```$', re.MULTILINE | re.DOTALL)
LINK = re.compile(r'\]\(([^)\s]+)\)')
HEADING = re.compile(r'^#+ (.+)$', re.MULTILINE)
RESULT = re.compile(r'the staging password is `(.+)`, rotate it')
FINDING_LINE = re.compile(r"password 25 41 \(('[a-z-]+', )*'[a-z-]+',?\) \[redacted password 1\]")
"""What the `find` example prints for the password in its text: kind, offsets, stages, placeholder."""
SEED = 20261210


def python_blocks(page: str) -> list[str]:
    """Return the code of every fenced Python block of a page, in page order.

    Returns:
        The code of each block whose fence names Python.
    """
    return [match[2] for match in FENCE.finditer(page) if match[1] == 'python']


def without_fences(page: str) -> str:
    return FENCE.sub('', page)


def anchor(heading: str) -> str:
    """Return the anchor GitHub gives a heading.

    Returns:
        The heading lowercased, with every character other than a letter, digit, space or hyphen
        dropped and each space turned into a hyphen.
    """
    kept = ''.join(char for char in heading.lower() if char.isalnum() or char in ' -')
    return kept.replace(' ', '-')


def link_targets(path: Path) -> list[str]:
    return LINK.findall(without_fences(path.read_text(encoding='utf-8')))


def repository_links(path: Path) -> list[str]:
    """Return every link of a page that points at a file of the repository.

    A page at the repository root links such a file by a relative path or by the absolute address of
    the file on the default branch.

    Returns:
        The path of each linked file from the repository root, with its fragment when the link has one.
    """
    return [target.removeprefix(BLOB) for target in link_targets(path) if target.startswith(BLOB) or '://' not in target]


def make_value(rng: random.Random) -> str:
    """Return a password of letters and digits that holds both.

    A value after a naming word made of letters alone reads as a word, which the rules leave to the
    model, so every drawn value holds a letter and a digit.

    Returns:
        Sixteen random letters and digits with at least one of each.
    """
    return synth.random_string(rng, synth.LETTERS, 1) + synth.random_string(rng, synth.ALNUM, 14) + rng.choice(synth.DIGITS)


def replacement(clean: object, value: str) -> str:
    """Return what took the place of the generated password in an example's result.

    Returns:
        The text between the backticks of the result, which must not hold the password.
    """
    assert isinstance(clean, str)
    assert value not in clean
    match = RESULT.fullmatch(clean)
    assert match is not None, clean
    return match[1]


def painted(root: ET.Element) -> list[ET.Element]:
    """Return the elements of an image that carry a fill, in the order they are painted.

    Returns:
        Every element with a `fill` attribute, in document order.
    """
    return [element for element in root.iter() if element.get('fill') is not None]


def luminance(color: str) -> float:
    """Return the relative luminance of a `#RRGGBB` color, as WCAG 2 defines it.

    Returns:
        A number from 0 for black to 1 for white.
    """
    channels = [int(color[index : index + 2], 16) / 255 for index in (1, 3, 5)]
    red, green, blue = (channel / 12.92 if channel <= 0.04045 else ((channel + 0.055) / 1.055) ** 2.4 for channel in channels)
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def test_readme_opens_with_the_logo_block_and_no_heading_above_it() -> None:
    page = README.read_text(encoding='utf-8')

    assert page.startswith(LOGO_BLOCK + '\n')
    first_prose = page[len(LOGO_BLOCK) + 1 :].split('\n', 1)[0]
    assert first_prose.strip()
    assert not first_prose.startswith(('#', '<'))
    assert '\n# ' not in without_fences(page)


def test_readme_shows_one_logo_file_whatever_the_color_scheme() -> None:
    """The page theme can differ from the browser's color scheme, so an image chosen by either can be the wrong one."""
    page = without_fences(README.read_text(encoding='utf-8'))

    assert IMAGE_ADDRESS.findall(page) == [f'{RAW}/{LOGO.name}']
    for switch in SCHEME_SWITCHES:
        assert switch not in page, switch


def test_readme_shows_every_file_of_the_images_directory() -> None:
    page = README.read_text(encoding='utf-8')
    names = sorted(path.name for path in IMAGES.iterdir())

    assert names
    for name in names:
        assert f'{RAW}/{name}' in page, name


def test_logo_file_is_an_svg_with_a_view_box() -> None:
    data = LOGO.read_bytes()

    root = ET.fromstring(data)

    assert root.tag == SVG_ROOT
    assert len(root.get('viewBox', '').split()) == 4
    assert b'\r' not in data


def test_logo_paints_an_opaque_plate_of_its_own_before_anything_else() -> None:
    """The plate is the background of everything the logo draws, so the logo looks the same on a light and on a dark page."""
    data = LOGO.read_bytes()
    root = ET.fromstring(data)
    _, _, width, height = root.get('viewBox', '').split()

    plate = painted(root)[0]

    assert plate.tag == f'{SVG}rect'
    assert plate in list(root)
    assert (plate.get('x'), plate.get('y'), plate.get('width'), plate.get('height')) == ('0', '0', width, height)
    assert plate.get('fill', '').upper() == PLATE_FILL
    assert not {'opacity', 'fill-opacity', 'transform', 'style'} & set(plate.keys())
    assert all(element.tag != f'{SVG}style' for element in root.iter())
    assert b'prefers-color-scheme' not in data


def placement(element: ET.Element) -> tuple[float, float, float]:
    """Return how an element placed by `translate(x y) scale(s)` is moved and scaled.

    Returns:
        The horizontal part of the translation, its vertical part, and the scale.
    """
    match = PLACEMENT.fullmatch(element.get('transform', ''))
    assert match is not None, element.get('transform')
    return float(match[1]), float(match[2]), float(match[3])


def content_shift(root: ET.Element) -> tuple[float, float]:
    """Return how far the group that holds the bars and the lettering is moved from the corner of the plate.

    Returns:
        The horizontal and the vertical part of the group's translation.
    """
    [content] = [group for group in root.iter(f'{SVG}g') if group.find(f'{SVG}path') is not None]
    match = CONTENT_SHIFT.fullmatch(content.get('transform', ''))
    assert match is not None, content.get('transform')
    return float(match[1]), float(match[2])


def bars_of(root: ET.Element) -> ET.Element:
    """Return the group that draws the bars of the mark.

    Returns:
        The one group whose own children include a rectangle.
    """
    [bars] = [group for group in root.iter(f'{SVG}g') if group.find(f'{SVG}rect') is not None]
    return bars


def bar_rows(bars: ET.Element) -> list[tuple[float, float]]:
    """Return where each bar starts from the top of its group and how tall it is.

    Returns:
        The `y` and the `height` of every rectangle of the group.
    """
    return [(float(bar.get('y', '')), float(bar.get('height', ''))) for bar in bars.iter(f'{SVG}rect')]


def outline_boxes(lettering: ET.Element) -> list[tuple[float, float, float, float]]:
    """Return the box each outline of the lettering fits in, in the lettering's own units.

    Returns:
        The left, right, top and bottom of the points that draw each outline, ordered from left to right.
    """
    data = lettering.get('d', '')
    assert set(re.findall(r'[A-Za-z]', data)) <= set('MLCZ'), 'only M, L, C and Z list their points as pairs'
    boxes = []
    for outline in data.split('M')[1:]:
        numbers = [float(number) for number in NUMBER.findall(outline)]
        across, down = numbers[0::2], numbers[1::2]
        boxes.append((min(across), max(across), min(down), max(down)))
    return sorted(boxes)


def test_logo_lettering_is_centered_on_the_bars_from_top_to_bottom() -> None:
    """The lettering has capitals and no descender, so its height runs from the top of a capital to the baseline."""
    root = ET.fromstring(LOGO.read_bytes())
    [lettering] = list(root.iter(f'{SVG}path'))
    bars = bars_of(root)
    _, shift, scale = placement(lettering)
    _, bars_shift, bars_scale = placement(bars)

    boxes = outline_boxes(lettering)
    letters_top = shift + scale * min(top for _, _, top, _ in boxes)
    letters_bottom = shift + scale * max(bottom for _, _, _, bottom in boxes)
    rows = bar_rows(bars)
    bars_top = bars_shift + bars_scale * min(top for top, _ in rows)
    bars_bottom = bars_shift + bars_scale * max(top + tall for top, tall in rows)

    assert len(boxes) > len('Secret Redactor')
    assert abs((letters_top + letters_bottom) / 2 - (bars_top + bars_bottom) / 2) < 0.5


def test_logo_lettering_is_two_words_that_each_start_with_a_tall_letter() -> None:
    """The display name is two words with a capital each, and the package name is one run of lowercase letters.

    Most outlines are lowercase letters without an ascender, so the median top of the boxes is the top of
    a letter such as `e` and the median bottom is the baseline. The space between the two words is about
    as wide as the body of such a letter is tall, several times the widest space inside a word, a hyphen
    included.
    """
    [lettering] = list(ET.fromstring(LOGO.read_bytes()).iter(f'{SVG}path'))

    boxes = outline_boxes(lettering)
    body_top = statistics.median(top for _, _, top, _ in boxes)
    body = statistics.median(bottom for _, _, _, bottom in boxes) - body_top
    word_starts = [boxes[0]]
    reach = boxes[0][1]
    for box in boxes[1:]:
        if box[0] - reach > body / 2:
            word_starts.append(box)
        reach = max(reach, box[1])

    assert len(word_starts) == 2
    assert all(body_top - top > body / 4 for _, _, top, _ in word_starts)


def test_logo_plate_is_centered_on_the_bars_from_top_to_bottom() -> None:
    """The lettering is centered on the bars, so a plate centered on them leaves the same margin above and below."""
    root = ET.fromstring(LOGO.read_bytes())
    _, _, _, height = root.get('viewBox', '').split()
    _, down = content_shift(root)
    bars = bars_of(root)
    _, bars_shift, bars_scale = placement(bars)

    rows = bar_rows(bars)
    bars_top = down + bars_shift + bars_scale * min(top for top, _ in rows)
    bars_bottom = down + bars_shift + bars_scale * max(top + tall for top, tall in rows)

    assert abs((bars_top + bars_bottom) / 2 - float(height) / 2) < 0.5


def test_logo_leaves_the_same_margin_left_of_the_bars_and_right_of_the_lettering() -> None:
    root = ET.fromstring(LOGO.read_bytes())
    _, _, width, _ = root.get('viewBox', '').split()
    right_shift, _ = content_shift(root)
    [lettering] = list(root.iter(f'{SVG}path'))
    bars = bars_of(root)
    letters_right, _, letters_scale = placement(lettering)
    bars_right, _, bars_scale = placement(bars)

    reach = max(right for _, right, _, _ in outline_boxes(lettering))
    bars_start = min(float(bar.get('x', '')) for bar in bars.iter(f'{SVG}rect'))
    left_margin = right_shift + bars_right + bars_scale * bars_start
    right_margin = float(width) - (right_shift + letters_right + letters_scale * reach)

    assert left_margin > 0
    assert abs(left_margin - right_margin) < 1


def test_logo_lettering_contrasts_with_the_plate() -> None:
    plate, *others = painted(ET.fromstring(LOGO.read_bytes()))
    lettering = [element for element in others if element.tag == f'{SVG}path']

    assert lettering
    for element in lettering:
        darker, lighter = sorted(luminance(part.get('fill', '')) for part in (plate, element))
        assert (lighter + 0.05) / (darker + 0.05) >= READABLE_CONTRAST


def test_readme_holds_no_relative_link() -> None:
    """The package index shows the README as well and resolves no relative link."""
    targets = link_targets(README)

    assert targets
    assert [target for target in targets if '://' not in target] == []


def test_readme_links_github_only_by_the_address_of_a_repository_file() -> None:
    """A link with a mistyped owner, repository or branch would skip the check of the file it names."""
    targets = [target for target in link_targets(README) if target.startswith('https://github.com/')]

    assert targets
    assert [target for target in targets if not target.startswith(BLOB)] == []


@pytest.mark.parametrize('page', [README, SECURITY], ids=['readme', 'security'])
def test_every_link_into_the_repository_names_a_file_and_heading_that_exist(page: Path) -> None:
    links = repository_links(page)

    assert links
    for target in links:
        file_part, _, fragment = target.partition('#')
        linked = (ROOT / file_part).resolve() if file_part else page
        assert linked.is_file(), target
        if fragment:
            headings = HEADING.findall(without_fences(linked.read_text(encoding='utf-8')))
            assert fragment in {anchor(heading) for heading in headings}, target


def test_readme_links_every_docs_page_the_results_table_and_the_policies() -> None:
    links = repository_links(README)
    linked = {(ROOT / target.partition('#')[0]).resolve() for target in links}

    pages = sorted((ROOT / 'docs').glob('*.md'))
    assert pages
    for page in pages:
        assert page.resolve() in linked, page.name
    for name in ('benchmark/results.md', 'SECURITY.md', 'CONTRIBUTING.md', 'LICENSE', 'THIRD_PARTY_NOTICES.md'):
        assert (ROOT / name).resolve() in linked, name
    assert 'docs/models.md#the-download-timeout' in links


def test_readme_names_every_extra_the_package_declares() -> None:
    extras = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))['project']['optional-dependencies']
    page = README.read_text(encoding='utf-8')

    assert extras
    for extra in extras:
        assert f"pip install 'secret-redactor[{extra}]'" in page, extra


def test_readme_fetch_command_is_the_package_command() -> None:
    page = README.read_text(encoding='utf-8')
    [command] = [line for match in FENCE.finditer(page) for line in match[2].splitlines() if 'fetch-model' in line]
    program, module_flag, module, subcommand, directory = command.split()

    result = subprocess.run(
        [sys.executable, module_flag, module, subcommand, '--help'],
        capture_output=True,
        text=True,
        check=False,
    )

    assert program == 'python'
    assert directory == DOCUMENTED_MODEL_DIR
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith(f'usage: python -m secret_redactor {subcommand} ')


@pytest.mark.model
def test_readme_python_examples_run_in_order(model_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    blocks = python_blocks(README.read_text(encoding='utf-8'))
    rng = random.Random(SEED)
    namespace: dict[str, object] = {'__name__': 'readme'}
    replaced: list[str] = []
    values: list[str] = []

    assert len(blocks) >= 4
    for block in blocks:
        value = make_value(rng)
        values.append(value)
        code = block.replace(repr(DOCUMENTED_MODEL_DIR), repr(str(model_dir))).replace('...', value)
        namespace.pop('clean', None)
        exec(compile(code, str(README), 'exec'), namespace)
        if 'clean' in namespace:
            replaced.append(replacement(namespace['clean'], value))

    assert replaced == ['[redacted password 1]', '[redacted password 1]', '<<password #1>>']
    printed = capsys.readouterr().out.splitlines()
    assert printed
    for line in printed:
        assert FINDING_LINE.fullmatch(line), line
        assert all(value not in line for value in values)
    redactor = namespace['redactor']
    assert isinstance(redactor, Redactor)
    with pytest.raises(RedactorClosedError):
        redactor.redact('text')
