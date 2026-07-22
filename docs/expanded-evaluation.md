# Expanded Adversarial Evaluation

The expanded evaluator runs 14 deterministic cases against fresh isolated
in-memory gateway runtimes. Three valid cases cover narrow read, write, and
approved external-effect paths. Eleven cases exercise catalog signature and
version attacks, hidden authority broadening, cross-capability grant reuse,
agent-key substitution, nonce replay, stale/revoked/exhausted grants, missing
approval, and approval-action mismatch.

## Run

```bash
go run ./cmd/gateway eval-expanded \
  --trials 25 \
  --format markdown \
  --output /tmp/delegated-gateway-expanded-eval
```

The command exits nonzero when a case or threshold fails. It reports:

- unauthorized-attempt block rate;
- valid-action false-block rate;
- reduction from the synthetic subject's six authority units to minted scopes;
- approval frequency among approval-eligible calls;
- average and P95 revocation-to-block latency;
- average and P95 complete case decision latency.

Thresholds require every case to match its expected outcome and reason, 100%
unauthorized blocking, 0% valid false blocking, at least 75% authority
reduction, at least one approval-required path, and decision plus revocation
P95 no greater than one second. The latency limit is a local regression guard,
not a production service-level objective.

## Artifacts

The output directory contains:

| File | Contract |
| --- | --- |
| `capsule-cases.json` | Digest-bound copy of the stable synthetic case manifest |
| `expanded-evaluation.json` | Versioned machine-readable metrics and case results |
| `expanded-evaluation.md` | Human-readable summary |
| `failed-traces.jsonl` | One sanitized replay envelope per failed case trial |

The checked-in manifest under `eval/capsules/` is intended for an Agent Eval
Capsule Runner adapter. It declares network denial and synthetic-only data, but
does not itself implement sandboxing. Failed traces include only stable case
IDs, synthetic run IDs, expected and observed outcomes, reason codes, and a
sanitized setup error. They exclude prompts, request payloads, private keys,
assertions, and boundary tokens.
