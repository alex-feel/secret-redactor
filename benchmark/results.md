# Benchmark results

This page is rendered from `results.json` by `python -m benchmark run --write`. The metrics are defined in [the benchmark documentation](../docs/benchmark.md).

- Platform: Linux x86_64, CPython 3.14
- Generated cases: seed 20261208, 2000 cases
- Caught fraction: 0.8

## Totals

| Configuration | Cases | Caught | Fully masked | Partial | Missed | Flagged | Leak % | Over-masking % | Second-pass changes | Placeholders reported |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| rules | 2000 | 1220 | 1214 | 0 | 255 | 17 | 2.48 | 0.07 | 0 | 0 |
| model | 2000 | 1148 | 985 | 174 | 153 | 42 | 2.89 | 2.12 | 20 | 0 |
| default | 2000 | 1397 | 1396 | 2 | 76 | 30 | 0.73 | 0.26 | 6 | 0 |
| default-onnx | 2000 | 1397 | 1396 | 2 | 76 | 30 | 0.73 | 0.26 | 6 | 0 |
| default-password-shapes | 2000 | 1470 | 1466 | 4 | 1 | 56 | 0.03 | 0.36 | 7 | 0 |

## rules

Runs the built-in rule stages of `default_rules()` alone.

### rules by category

| Category | Cases | Caught | Fully masked | Partial | Missed | Flagged | Leak % | Over-masking % | Second-pass changes | Placeholders reported |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| named-password | 106 | 83 | 79 | 0 | 23 | 0 | 22.13 | 0.10 | 0 | 0 |
| unnamed-password | 106 | 0 | 0 | 0 | 106 | 0 | 100.00 | 0.00 | 0 | 0 |
| login-password | 106 | 43 | 43 | 0 | 63 | 0 | 61.30 | 0.46 | 0 | 0 |
| human-password | 106 | 43 | 41 | 0 | 63 | 0 | 59.43 | 0.00 | 0 | 0 |
| provider-token | 106 | 106 | 106 | 0 | 0 | 0 | 0.00 | 0.80 | 0 | 0 |
| query-token | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.00 | 0 | 0 |
| url-userinfo | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.00 | 0 | 0 |
| connection-string | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.00 | 0 | 0 |
| env-block | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.00 | 0 | 0 |
| authorization-header | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.00 | 0 | 0 |
| curl-user | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.08 | 0 | 0 |
| curl-header | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.00 | 0 | 0 |
| private-key | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.00 | 0 | 0 |
| long-message | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.01 | 0 | 0 |
| chat | 105 | 0 | 0 | 0 | 0 | 0 | 0.00 | 0.00 | 0 | 0 |
| identifier | 70 | 0 | 0 | 0 | 0 | 2 | 0.00 | 0.92 | 0 | 0 |
| naming-word | 105 | 0 | 0 | 0 | 0 | 10 | 0.00 | 1.63 | 0 | 0 |
| documentation | 105 | 0 | 0 | 0 | 0 | 0 | 0.00 | 0.00 | 0 | 0 |
| must-stay | 105 | 0 | 0 | 0 | 0 | 3 | 0.00 | 0.27 | 0 | 0 |
| password-look-alike | 35 | 0 | 0 | 0 | 0 | 2 | 0.00 | 2.35 | 0 | 0 |

### rules by language

| Language | Cases | Caught | Fully masked | Partial | Missed | Flagged | Leak % | Over-masking % | Second-pass changes | Placeholders reported |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ru | 670 | 396 | 395 | 0 | 99 | 4 | 3.03 | 0.09 | 0 | 0 |
| en | 665 | 417 | 415 | 0 | 73 | 5 | 2.26 | 0.05 | 0 | 0 |
| mixed | 665 | 407 | 404 | 0 | 83 | 8 | 2.18 | 0.08 | 0 | 0 |

### rules: flagged negative cases by stage

| Category | Negatives | Flagged | Flagged by stage |
| --- | --- | --- | --- |
| chat | 105 | 0 | none |
| identifier | 70 | 2 | entropy 1, key-values 1 |
| naming-word | 105 | 10 | key-values 7, keywords 7, url-credentials 10 |
| documentation | 105 | 0 | none |
| must-stay | 105 | 3 | keywords 3 |
| password-look-alike | 35 | 2 | entropy 2 |

## model

Runs the default model stage alone.

### model by category

| Category | Cases | Caught | Fully masked | Partial | Missed | Flagged | Leak % | Over-masking % | Second-pass changes | Placeholders reported |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| named-password | 106 | 68 | 50 | 24 | 14 | 0 | 22.18 | 0.12 | 0 | 0 |
| unnamed-password | 106 | 43 | 30 | 19 | 44 | 0 | 45.55 | 0.04 | 0 | 0 |
| login-password | 106 | 67 | 50 | 19 | 20 | 0 | 29.51 | 0.46 | 0 | 0 |
| human-password | 106 | 96 | 75 | 0 | 10 | 0 | 10.90 | 0.02 | 0 | 0 |
| provider-token | 106 | 103 | 101 | 1 | 2 | 0 | 2.38 | 0.22 | 0 | 0 |
| query-token | 105 | 105 | 102 | 0 | 0 | 0 | 0.50 | 21.67 | 0 | 0 |
| url-userinfo | 105 | 98 | 87 | 5 | 2 | 0 | 6.38 | 43.49 | 2 | 0 |
| connection-string | 105 | 74 | 56 | 20 | 11 | 0 | 14.49 | 3.83 | 4 | 0 |
| env-block | 105 | 55 | 39 | 47 | 3 | 0 | 11.03 | 0.03 | 14 | 0 |
| authorization-header | 105 | 103 | 101 | 0 | 2 | 0 | 1.30 | 0.48 | 0 | 0 |
| curl-user | 105 | 41 | 34 | 24 | 40 | 0 | 46.39 | 1.50 | 0 | 0 |
| curl-header | 105 | 105 | 98 | 0 | 0 | 0 | 0.14 | 0.63 | 0 | 0 |
| private-key | 105 | 105 | 92 | 0 | 0 | 0 | 0.06 | 0.99 | 0 | 0 |
| long-message | 105 | 85 | 70 | 15 | 5 | 0 | 9.85 | 0.02 | 0 | 0 |
| chat | 105 | 0 | 0 | 0 | 0 | 0 | 0.00 | 0.00 | 0 | 0 |
| identifier | 70 | 0 | 0 | 0 | 0 | 11 | 0.00 | 6.52 | 0 | 0 |
| naming-word | 105 | 0 | 0 | 0 | 0 | 0 | 0.00 | 0.00 | 0 | 0 |
| documentation | 105 | 0 | 0 | 0 | 0 | 1 | 0.00 | 0.07 | 0 | 0 |
| must-stay | 105 | 0 | 0 | 0 | 0 | 24 | 0.00 | 29.27 | 0 | 0 |
| password-look-alike | 35 | 0 | 0 | 0 | 0 | 6 | 0.00 | 2.29 | 0 | 0 |

### model by language

| Language | Cases | Caught | Fully masked | Partial | Missed | Flagged | Leak % | Over-masking % | Second-pass changes | Placeholders reported |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ru | 670 | 380 | 328 | 66 | 49 | 19 | 3.22 | 2.47 | 9 | 0 |
| en | 665 | 391 | 328 | 57 | 42 | 16 | 3.04 | 2.13 | 5 | 0 |
| mixed | 665 | 377 | 329 | 51 | 62 | 7 | 2.47 | 1.81 | 6 | 0 |

### model: flagged negative cases by stage

| Category | Negatives | Flagged | Flagged by stage |
| --- | --- | --- | --- |
| chat | 105 | 0 | none |
| identifier | 70 | 11 | newmean 11 |
| naming-word | 105 | 0 | none |
| documentation | 105 | 1 | newmean 1 |
| must-stay | 105 | 24 | newmean 24 |
| password-look-alike | 35 | 6 | newmean 6 |

## default

Runs the default pipeline: `default_steps` around the default model.

### default by category

| Category | Cases | Caught | Fully masked | Partial | Missed | Flagged | Leak % | Over-masking % | Second-pass changes | Placeholders reported |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| named-password | 106 | 98 | 98 | 0 | 8 | 0 | 5.62 | 0.59 | 0 | 0 |
| unnamed-password | 106 | 61 | 60 | 1 | 44 | 0 | 37.99 | 0.18 | 0 | 0 |
| login-password | 106 | 88 | 88 | 1 | 17 | 0 | 17.24 | 0.88 | 0 | 0 |
| human-password | 106 | 99 | 99 | 0 | 7 | 0 | 6.31 | 0.36 | 0 | 0 |
| provider-token | 106 | 106 | 106 | 0 | 0 | 0 | 0.00 | 1.31 | 0 | 0 |
| query-token | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 2.04 | 0 | 0 |
| url-userinfo | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.00 | 0 | 0 |
| connection-string | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.31 | 5 | 0 |
| env-block | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.03 | 0 | 0 |
| authorization-header | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.48 | 0 | 0 |
| curl-user | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 1.00 | 0 | 0 |
| curl-header | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.34 | 0 | 0 |
| private-key | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 1.08 | 1 | 0 |
| long-message | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.03 | 0 | 0 |
| chat | 105 | 0 | 0 | 0 | 0 | 0 | 0.00 | 0.00 | 0 | 0 |
| identifier | 70 | 0 | 0 | 0 | 0 | 8 | 0.00 | 3.85 | 0 | 0 |
| naming-word | 105 | 0 | 0 | 0 | 0 | 10 | 0.00 | 1.63 | 0 | 0 |
| documentation | 105 | 0 | 0 | 0 | 0 | 1 | 0.00 | 0.07 | 0 | 0 |
| must-stay | 105 | 0 | 0 | 0 | 0 | 3 | 0.00 | 0.27 | 0 | 0 |
| password-look-alike | 35 | 0 | 0 | 0 | 0 | 8 | 0.00 | 6.20 | 0 | 0 |

### default by language

| Language | Cases | Caught | Fully masked | Partial | Missed | Flagged | Leak % | Over-masking % | Second-pass changes | Placeholders reported |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ru | 670 | 472 | 472 | 0 | 23 | 9 | 0.66 | 0.26 | 1 | 0 |
| en | 665 | 468 | 468 | 1 | 21 | 11 | 0.73 | 0.28 | 1 | 0 |
| mixed | 665 | 457 | 456 | 1 | 32 | 10 | 0.79 | 0.23 | 4 | 0 |

### default: flagged negative cases by stage

| Category | Negatives | Flagged | Flagged by stage |
| --- | --- | --- | --- |
| chat | 105 | 0 | none |
| identifier | 70 | 8 | entropy 1, key-values 1, newmean 6 |
| naming-word | 105 | 10 | key-values 7, keywords 7, url-credentials 10 |
| documentation | 105 | 1 | newmean 1 |
| must-stay | 105 | 3 | keywords 3 |
| password-look-alike | 35 | 8 | entropy 2, newmean 6 |

## default-onnx

Runs the default steps around the ONNX route of the default model.

### default-onnx by category

| Category | Cases | Caught | Fully masked | Partial | Missed | Flagged | Leak % | Over-masking % | Second-pass changes | Placeholders reported |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| named-password | 106 | 98 | 98 | 0 | 8 | 0 | 5.62 | 0.59 | 0 | 0 |
| unnamed-password | 106 | 61 | 60 | 1 | 44 | 0 | 37.99 | 0.18 | 0 | 0 |
| login-password | 106 | 88 | 88 | 1 | 17 | 0 | 17.24 | 0.88 | 0 | 0 |
| human-password | 106 | 99 | 99 | 0 | 7 | 0 | 6.31 | 0.36 | 0 | 0 |
| provider-token | 106 | 106 | 106 | 0 | 0 | 0 | 0.00 | 1.31 | 0 | 0 |
| query-token | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 2.04 | 0 | 0 |
| url-userinfo | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.00 | 0 | 0 |
| connection-string | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.31 | 5 | 0 |
| env-block | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.03 | 0 | 0 |
| authorization-header | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.48 | 0 | 0 |
| curl-user | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 1.00 | 0 | 0 |
| curl-header | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.34 | 0 | 0 |
| private-key | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 1.08 | 1 | 0 |
| long-message | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.03 | 0 | 0 |
| chat | 105 | 0 | 0 | 0 | 0 | 0 | 0.00 | 0.00 | 0 | 0 |
| identifier | 70 | 0 | 0 | 0 | 0 | 8 | 0.00 | 3.85 | 0 | 0 |
| naming-word | 105 | 0 | 0 | 0 | 0 | 10 | 0.00 | 1.63 | 0 | 0 |
| documentation | 105 | 0 | 0 | 0 | 0 | 1 | 0.00 | 0.07 | 0 | 0 |
| must-stay | 105 | 0 | 0 | 0 | 0 | 3 | 0.00 | 0.27 | 0 | 0 |
| password-look-alike | 35 | 0 | 0 | 0 | 0 | 8 | 0.00 | 6.20 | 0 | 0 |

### default-onnx by language

| Language | Cases | Caught | Fully masked | Partial | Missed | Flagged | Leak % | Over-masking % | Second-pass changes | Placeholders reported |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ru | 670 | 472 | 472 | 0 | 23 | 9 | 0.66 | 0.26 | 1 | 0 |
| en | 665 | 468 | 468 | 1 | 21 | 11 | 0.73 | 0.28 | 1 | 0 |
| mixed | 665 | 457 | 456 | 1 | 32 | 10 | 0.79 | 0.23 | 4 | 0 |

### default-onnx: flagged negative cases by stage

| Category | Negatives | Flagged | Flagged by stage |
| --- | --- | --- | --- |
| chat | 105 | 0 | none |
| identifier | 70 | 8 | entropy 1, key-values 1, newmean-onnx 6 |
| naming-word | 105 | 10 | key-values 7, keywords 7, url-credentials 10 |
| documentation | 105 | 1 | newmean-onnx 1 |
| must-stay | 105 | 3 | keywords 3 |
| password-look-alike | 35 | 8 | entropy 2, newmean-onnx 6 |

## default-password-shapes

Runs the default steps followed by the opt-in `PasswordShapes` stage.

### default-password-shapes by category

| Category | Cases | Caught | Fully masked | Partial | Missed | Flagged | Leak % | Over-masking % | Second-pass changes | Placeholders reported |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| named-password | 106 | 106 | 106 | 0 | 0 | 0 | 0.00 | 0.59 | 0 | 0 |
| unnamed-password | 106 | 103 | 99 | 3 | 0 | 0 | 1.51 | 0.18 | 0 | 0 |
| login-password | 106 | 105 | 105 | 1 | 0 | 0 | 0.34 | 0.88 | 0 | 0 |
| human-password | 106 | 105 | 105 | 0 | 1 | 0 | 0.95 | 0.36 | 1 | 0 |
| provider-token | 106 | 106 | 106 | 0 | 0 | 0 | 0.00 | 1.31 | 0 | 0 |
| query-token | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 2.04 | 0 | 0 |
| url-userinfo | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.00 | 0 | 0 |
| connection-string | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.31 | 5 | 0 |
| env-block | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.03 | 0 | 0 |
| authorization-header | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.48 | 0 | 0 |
| curl-user | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 1.00 | 0 | 0 |
| curl-header | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.34 | 0 | 0 |
| private-key | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 1.08 | 1 | 0 |
| long-message | 105 | 105 | 105 | 0 | 0 | 0 | 0.00 | 0.03 | 0 | 0 |
| chat | 105 | 0 | 0 | 0 | 0 | 0 | 0.00 | 0.00 | 0 | 0 |
| identifier | 70 | 0 | 0 | 0 | 0 | 8 | 0.00 | 3.85 | 0 | 0 |
| naming-word | 105 | 0 | 0 | 0 | 0 | 10 | 0.00 | 1.63 | 0 | 0 |
| documentation | 105 | 0 | 0 | 0 | 0 | 1 | 0.00 | 0.07 | 0 | 0 |
| must-stay | 105 | 0 | 0 | 0 | 0 | 3 | 0.00 | 0.27 | 0 | 0 |
| password-look-alike | 35 | 0 | 0 | 0 | 0 | 34 | 0.00 | 24.42 | 0 | 0 |

### default-password-shapes by language

| Language | Cases | Caught | Fully masked | Partial | Missed | Flagged | Leak % | Over-masking % | Second-pass changes | Placeholders reported |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ru | 670 | 494 | 494 | 1 | 0 | 17 | 0.01 | 0.36 | 1 | 0 |
| en | 665 | 488 | 487 | 2 | 0 | 21 | 0.03 | 0.45 | 1 | 0 |
| mixed | 665 | 488 | 485 | 1 | 1 | 18 | 0.04 | 0.29 | 5 | 0 |

### default-password-shapes: flagged negative cases by stage

| Category | Negatives | Flagged | Flagged by stage |
| --- | --- | --- | --- |
| chat | 105 | 0 | none |
| identifier | 70 | 8 | entropy 1, key-values 1, newmean 6 |
| naming-word | 105 | 10 | key-values 7, keywords 7, url-credentials 10 |
| documentation | 105 | 1 | newmean 1 |
| must-stay | 105 | 3 | keywords 3 |
| password-look-alike | 35 | 34 | entropy 2, newmean 6, password-shapes 34 |
