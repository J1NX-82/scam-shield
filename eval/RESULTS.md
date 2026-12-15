# Scam Shield evaluation

## Rules only (offline baseline)

50 examples (30 scams, 20 genuine)

| Precision | Recall | F1 | Accuracy |
|---|---|---|---|
| 100% | 93% | 0.97 | 96% |

Caught 28 of 30 scams; wrongly flagged 0 of 20 genuine messages.

Mistakes:

- `s25` (bn, electricity bill): expected **scam**, got **safe**
- `s26` (ta, lottery): expected **scam**, got **safe**
