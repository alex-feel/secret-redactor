"""Tests of how the keyword stage reads a Helm chart reference that stands right after a release name."""

import pytest

from secret_redactor.stages import Keywords


def found(text: str) -> list[str]:
    return [text[span.start : span.end] for span in Keywords().detect(text)]


@pytest.mark.parametrize(
    'text',
    [
        'helm install my-secret example-repo/app2-chart',
        'helm upgrade my-secret example-repo/app2-chart',
        'helm template my-secret example-repo/app2-chart',
        'helm pull my-secret example-repo/app2-chart',
        'helm fetch my-secret example-repo/app2-chart',
        'helm show my-secret example-repo/app2-chart',
        'helm inspect my-secret example-repo/app2-chart',
        'helm upgrade --install my-token example-repo/app2-chart',
        'helm\tinstall my-secret example-repo/app2-chart',
        'run helm install my-secret example-repo/app2-chart.',
        'helm install my-secret example-repo/app2-chart --namespace ops',
    ],
)
def test_a_chart_reference_in_a_helm_command_is_no_value(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('helm lint my-secret example-repo/app2-chart', 'example-repo/app2-chart'),
        ('helm uninstall my-secret example-repo/app2-chart', 'example-repo/app2-chart'),
        ('myhelm install my-secret example-repo/app2-chart', 'example-repo/app2-chart'),
        ('/usr/local/bin/helm install my-secret example-repo/app2-chart', 'example-repo/app2-chart'),
        ('helm install x y; deploy my-secret example-repo/app2-chart', 'example-repo/app2-chart'),
        ('helm install x y | deploy my-secret example-repo/app2-chart', 'example-repo/app2-chart'),
        ('helm install x y && deploy my-secret example-repo/app2-chart', 'example-repo/app2-chart'),
        ('helm install x y\ndeploy my-secret example-repo/app2-chart', 'example-repo/app2-chart'),
        ('the secret example-repo/app2-chart', 'example-repo/app2-chart'),
        ('helm install my-secret Example-repo/app2-chart', 'Example-repo/app2-chart'),
        ('helm install my-secret example_repo/app2-chart', 'example_repo/app2-chart'),
        ('helm install my-secret example.repo/app2-chart', 'example.repo/app2-chart'),
        ('helm install my-secret oci/example-repo/app2-chart', 'oci/example-repo/app2-chart'),
        ('helm install my-secret chart=example-repo/app2-chart', 'chart=example-repo/app2-chart'),
        ('helm install my-secret "example-repo/app2-chart"', 'example-repo/app2-chart'),
    ],
)
def test_other_tokens_keep_their_reading(text: str, expected: str) -> None:
    assert found(text) == [expected]


@pytest.mark.parametrize(
    'text',
    [
        'helm lint my-secret example-repo/app-chart',
        'the secret example-repo/app-chart',
        'helm install my-secret oci/example-repo/app-chart',
        'helm install my-secret "example-repo/app-chart"',
    ],
)
def test_a_reference_of_lowercase_letters_alone_is_no_value_outside_a_chart_position_either(text: str) -> None:
    assert found(text) == []


def test_a_reference_of_lowercase_letters_glued_after_a_name_is_still_a_value() -> None:
    assert found('helm install my-secret chart=example-repo/app-chart') == ['chart=example-repo/app-chart']


def test_a_credential_option_value_of_the_chart_shape_in_a_helm_command_is_left() -> None:
    assert found('helm install app example/chart --password abc/def123') == []
