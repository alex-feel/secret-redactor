"""Tests of how the keyword stage reads a Helm chart reference that stands right after a release name."""

import pytest

from secret_redactor.stages import Keywords


def found(text: str) -> list[str]:
    return [text[span.start : span.end] for span in Keywords().detect(text)]


@pytest.mark.parametrize(
    'text',
    [
        'helm install my-secret example-repo/app-chart',
        'helm upgrade my-secret example-repo/app-chart',
        'helm template my-secret example-repo/app-chart',
        'helm pull my-secret example-repo/app-chart',
        'helm fetch my-secret example-repo/app-chart',
        'helm show my-secret example-repo/app-chart',
        'helm inspect my-secret example-repo/app-chart',
        'helm upgrade --install my-token example-repo/app-chart',
        'helm\tinstall my-secret example-repo/app-chart',
        'run helm install my-secret example-repo/app-chart.',
        'helm install my-secret example-repo/app-chart --namespace ops',
    ],
)
def test_a_chart_reference_in_a_helm_command_is_no_value(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('helm lint my-secret example-repo/app-chart', 'example-repo/app-chart'),
        ('helm uninstall my-secret example-repo/app-chart', 'example-repo/app-chart'),
        ('myhelm install my-secret example-repo/app-chart', 'example-repo/app-chart'),
        ('/usr/local/bin/helm install my-secret example-repo/app-chart', 'example-repo/app-chart'),
        ('helm install x y; deploy my-secret example-repo/app-chart', 'example-repo/app-chart'),
        ('helm install x y | deploy my-secret example-repo/app-chart', 'example-repo/app-chart'),
        ('helm install x y && deploy my-secret example-repo/app-chart', 'example-repo/app-chart'),
        ('helm install x y\ndeploy my-secret example-repo/app-chart', 'example-repo/app-chart'),
        ('the secret example-repo/app-chart', 'example-repo/app-chart'),
        ('helm install my-secret Example-repo/app-chart', 'Example-repo/app-chart'),
        ('helm install my-secret example_repo/app-chart', 'example_repo/app-chart'),
        ('helm install my-secret example.repo/app-chart', 'example.repo/app-chart'),
        ('helm install my-secret oci/example-repo/app-chart', 'oci/example-repo/app-chart'),
        ('helm install my-secret chart=example-repo/app-chart', 'chart=example-repo/app-chart'),
        ('helm install my-secret "example-repo/app-chart"', 'example-repo/app-chart'),
    ],
)
def test_other_tokens_keep_their_reading(text: str, expected: str) -> None:
    assert found(text) == [expected]


def test_a_credential_option_value_of_the_chart_shape_in_a_helm_command_is_left() -> None:
    assert found('helm install app example/chart --password abc/def123') == []
