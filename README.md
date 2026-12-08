# Secure Context Pipeline (YourAI)

**A PII/PHI/privilege obfuscation layer that lets an application use external LLMs on highly sensitive documents (medical records, legal case files, financial disclosures) without recoverable personal data leaving its own infrastructure.**

Design notes, the threat-model Q&A, and Windows virtualenv commands are in [secure-context-pipeline/README.md](secure-context-pipeline/README.md).

![Local demo of a synthetic medical record: open a vault, seal the document, and restore the answer](docs/demo.gif)

Recorded locally with Playwright against the bundled synthetic medical sample and the offline mock model (41 seconds). The vault access key stays closed. Obfuscation token ids are shown as `[protected]`.

## The problem

Teams with sensitive documents want the reasoning power of frontier LLMs, but a contractual zero-retention promise is not a technical control. It cannot stop a misconfigured log, a provider incident, or a legal demand. The guarantee has to be enforced in code: nothing recoverable should cross the trust boundary.

## What it does

Full round trip:

```
detect -> obfuscate -> [leak gate] -> call LLM -> de-obfuscate -> restore
```

- **Detects** 15 entity types (`EntityType` in `secure-context-pipeline/secure_context_pipeline/models.py`):
  - PII: `PII_NAME`, `PII_SSN`, `PII_DOB`, `PII_ADDRESS`, `PII_EMAIL`, `PII_PHONE`
  - PHI: `PHI_MRN`, `PHI_DIAGNOSIS`, `PHI_MEDICATION`, `PHI_INSURANCE_ID`, `PHI_LAB_RESULT`
  - Financial: `FIN_ACCOUNT`, `FIN_TAX_ID`
  - Legal: `LEGAL_CLIENT`, `LEGAL_STRATEGY`

  Structured types use deterministic regex and lexicon recognizers. Names use Microsoft Presidio and spaCy (`en_core_web_lg`) when those are installed, and a capitalized-name heuristic when they are not.
- **Obfuscates** with a config switch, `OBFUSCATION_STRATEGY`. The default, `tokenization`, replaces every type with a typed opaque token. `pseudonymization` uses realistic stand-ins for names, addresses, dates of birth, emails, phones, and legal clients, and still tokenizes identifiers, diagnoses, medications, and legal strategy.
- **Gates** every outbound payload twice before any provider call: once against the session's known originals, then with `find_residual_pii`, which re-applies high-precision identifier patterns (SSN, email, phone, account, tax id, MRN, insurance id). Either hit raises `PIILeakError`. The HTTP service returns 422 and does not call the model.
- **Restores** originals after the model responds. A vault miss is replaced with `[UNAVAILABLE]`.
- **Audits** with an append-only JSONL trail. Events store token ids, entity types, and session ids. The writer has no field for an original value. Tests scan the log after pipeline runs.

Entities with confidence below `CONFIDENCE_THRESHOLD` (default `0.60`) are replaced with `[REDACTED]`.

## Architecture

```mermaid
flowchart LR
  Upload --> Store["SecureDocumentStore"]
  Store --> Detector["PIIDetector"]
  Detector --> Engine["ObfuscationEngine"]
  Engine --> Gate{"Leak gate"}
  Detector --> Vault[("SessionVault")]
  Engine --> Vault
  Gate -->|clean| LLM["External LLM"]
  Gate -->|blocked| Abort["PIILeakError"]
  LLM --> Restore["DeobfuscationEngine"]
  Vault --> Restore
  Restore --> Answer["Restored answer"]
  Restore -.-> Audit[("AuditLog")]
```

| Component | Role | Path |
|---|---|---|
| `SecureDocumentStore` | AES-256-GCM at rest under a per-user HKDF key | `secure-context-pipeline/secure_context_pipeline/store/store.py` |
| `PIIDetector` | Regex recognizers plus Presidio or the name heuristic | `secure-context-pipeline/secure_context_pipeline/detection/detector.py` |
| `ObfuscationEngine` | Offset-based replacement, idempotent per session | `secure-context-pipeline/secure_context_pipeline/obfuscation/engine.py` |
| `SessionVault` | Per-session AES-256-GCM map, destroyed on logout | `secure-context-pipeline/secure_context_pipeline/vault/vault.py` |
| `LLMContextInjector` | Anthropic, OpenAI, or an offline echo mock | `secure-context-pipeline/secure_context_pipeline/pipeline/injector.py` |
| Leak gates | Vault scan plus residual identifier scan | `secure-context-pipeline/secure_context_pipeline/pipeline/pipeline.py`, `secure-context-pipeline/secure_context_pipeline/pipeline/residual_scan.py` |
| `DeobfuscationEngine` | Restore tokens and pseudonyms | `secure-context-pipeline/secure_context_pipeline/deobfuscation/engine.py` |
| `AuditLog` | Append-only JSONL, token ids only | `secure-context-pipeline/secure_context_pipeline/audit/audit_log.py` |
| Key management | Fail closed in production; local envelope or AWS KMS | `secure-context-pipeline/secure_context_pipeline/security/keys.py` |
| HTTP service | FastAPI app | `secure-context-pipeline/secure_context_pipeline/api/app.py` |

Postgres is an optional vault backend (`VAULT_BACKEND=postgres`, `secure-context-pipeline/secure_context_pipeline/vault/postgres_vault.py`). The default vault is SQLite.

## Guardrails and evals

| Concern | How it is handled | Where |
|---|---|---|
| Data protection | The token-to-original map stays in the encrypted per-session vault and is destroyed on logout | `secure-context-pipeline/secure_context_pipeline/vault/vault.py` |
| Defense in depth | Two pre-call leak gates. A hit aborts with `PIILeakError` and HTTP 422 | `secure-context-pipeline/secure_context_pipeline/pipeline/pipeline.py`, `secure-context-pipeline/secure_context_pipeline/pipeline/residual_scan.py` |
| Cross-session isolation | Independent in-memory AES-256-GCM key per session | `secure-context-pipeline/secure_context_pipeline/vault/vault.py` |
| Key management | `KEY_WRAPPING` is `none`, `local` (AES-256-GCM under `SCP_KEK`), or `kms` (`KMS_KEY_ID`). Production refuses to start without a persistent master key | `secure-context-pipeline/secure_context_pipeline/security/keys.py` |
| Low-confidence entities | Confidence below 0.60 is redacted | `secure-context-pipeline/secure_context_pipeline/obfuscation/engine.py` |
| Audit | JSONL with token ids only. `tests/test_pipeline.py` and `tests/test_audit_compliance.py` scan the log | `secure-context-pipeline/secure_context_pipeline/audit/audit_log.py` |
| Red-team suite | Prompt injection, cross-session token guessing, re-identification, use after destroy, residual-gate bypass | `secure-context-pipeline/tests/test_red_team.py` |
| Workflow file | Secret grep, mypy, fixture validation, full suite, per-entity recall of at least 80% (`--min-recall 0.80`), 100-run leak scan, in-container Presidio + spaCy run | `secure-context-pipeline/.github/workflows/ci.yml` |
| Service | `/health`, `/ui`, and `/samples` are open. `/sessions`, `/documents`, and `/run` require the `X-API-Key` header when `SERVICE_API_KEY` is set. `/events` takes that key as a query parameter | `secure-context-pipeline/secure_context_pipeline/api/app.py` |

GitHub Actions only loads workflows from the repository-root `.github/workflows` directory. This file lives under `secure-context-pipeline/`, so those jobs do not run on pull requests today. See [Measured results](#measured-results) for the current mypy status.

The scoring rubric and eval-to-test map are in [EVALS_SecureContextPipeline.md](EVALS_SecureContextPipeline.md). Golden-fixture rules are in [GOLDEN_DATASET_RULES.md](GOLDEN_DATASET_RULES.md). The product spec is [PRD_SecureContextPipeline.md](PRD_SecureContextPipeline.md).

## Measured results

Local run on Python 3.12 from `secure-context-pipeline/`, after `pip install -r requirements.txt` and `pip install -e ".[api]"`. Presidio and spaCy were not installed, so detection used the regex and name-heuristic path. `SCP_TEST_PG_DSN` was unset.

- **Tests:** 81 passed, 1 skipped (82 collected). The skip is `tests/test_postgres_vault.py::TestPostgresVaultLive::test_roundtrip_isolation_and_destroy`. Without the `api` extra, the five FastAPI tests skip as well (`pytest.importorskip("fastapi")`).
- **Detection recall:** 95% overall (57/60) from `python scripts/recall_benchmark.py`. Per-entity minimum in that run was 80% (`FIN_ACCOUNT` 4/5, `PII_NAME` 15/17). The script's default gate is 80% per entity type, and that run passed.
- **Leakage scan:** 0 leaks across 100 obfuscation passes from `python scripts/pii_leakage_scan.py --runs 100`. The script counts original values that remain in the obfuscated text for entities at or above 0.60 confidence.
- **Performance tests:** passed the ceilings in `tests/test_performance.py`: obfuscation under 2 s per 2,000 words, vault lookup under 5 ms, de-obfuscation under 500 ms per 500 tokens.
- **mypy:** `mypy secure_context_pipeline` with mypy 2.4.1 checked 39 source files and reported 1 error, in `secure_context_pipeline/pipeline/injector.py` (the offline mock response).
- **In-container Presidio + spaCy suite:** defined in the workflow file and the Docker image. It was not re-run for these numbers.

[ONBOARDING.md](ONBOARDING.md) records an AWS deploy on 2026-05-22 (ECS Fargate, ALB, ECR, Secrets Manager). The ALB hostname in that file had no DNS record on 2026-12-08.

## Quickstart

Commands are run from `secure-context-pipeline/`. With `ANTHROPIC_API_KEY` unset, the injector uses a deterministic offline echo mock. `.env.example` sets that variable to the placeholder `sk-ant-...`, which is non-empty, so copying the example unchanged makes the injector attempt a live Anthropic call. Set a real key only when you want one. OpenAI is the same pattern via `OPENAI_API_KEY` and the `openai` extra.

Docker (image installs Presidio, spaCy, and `en_core_web_lg`):

```bash
cd secure-context-pipeline
docker compose build
docker compose run --rm app pytest tests/ -v
docker compose run --rm app python demo.py
```

Local virtualenv (Python 3.11+):

```bash
cd secure-context-pipeline
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pip install -e ".[api]"
pytest tests/ -v
python demo.py
```

`pip install -e . --no-deps` after `requirements.txt` is enough for the core package. The `api` extra is what installs FastAPI so the service tests and the command below run.

As a service:

```bash
pip install -e ".[api]"
uvicorn secure_context_pipeline.api.app:app --host 0.0.0.0 --port 8000
```

Other checks, from the same directory:

```bash
python scripts/recall_benchmark.py --min-recall 0.80
python scripts/pii_leakage_scan.py --runs 100
python tests/fixtures/golden/validate_fixtures.py --fixture-dir tests/fixtures/golden
mypy secure_context_pipeline
```

## Tech stack

Python 3.11+ (async). FastAPI and uvicorn are an optional extra. Microsoft Presidio and spaCy are installed in the Docker image (`secure-context-pipeline/Dockerfile`, `requirements-nlp.txt`) and are optional locally. Cryptography is AES-256-GCM and HKDF. AWS KMS wrapping needs the `kms` extra (`boto3`). The Postgres vault needs the `postgres` extra (`asyncpg`). Docker Compose, Terraform for ECS Fargate (`secure-context-pipeline/deploy/aws/`), and Kubernetes manifests (`secure-context-pipeline/deploy/k8s.yaml`).

## Project context

Built for **YourAI**. Continuation notes are in [ONBOARDING.md](ONBOARDING.md).
