"""The benchmark of Secret Redactor: generated labeled texts, the shipped configurations and their scores.

The benchmark is part of the repository, not of the installed package. It uses only the standard
library and `secret_redactor`, and it generates every case at run time from a seed. `python -m benchmark
run` scores the shipped configurations, `external` scores another redactor's command on the same cases,
and `render-comparison` writes the comparison page from the stored comparison data.
"""
