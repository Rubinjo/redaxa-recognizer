# Redaxa Recognizer

Recognize sensitive spans in plain text or raw Markdown, then optionally mask them.
The same Python engine powers the FastAPI service and in-process callers. Inference
runs locally. There are no storage, queue, PDF, telemetry or LLM service dependencies.

## Run locally with Compose

Use Docker Engine with Compose v2 on Linux or Docker Desktop with Linux
containers. From the repository root, run

```sh
docker compose up --build -d
docker compose ps --all
```

The [Compose service](docker-compose.yml) listens on `127.0.0.1:8001`, leaving
port 8000 free for Document Processing. On first startup it downloads about
1.2 GB of [GLiNER2 PII weights](https://huggingface.co/fastino/gliner2-privacy-filter-PII-multi).
Follow startup with `docker compose logs -f recognizer`. Once the service is
healthy, open [Swagger UI](http://127.0.0.1:8001/docs) or check
[`/health`](http://127.0.0.1:8001/health).

The image runs as an unprivileged user with CPU Torch. Stop the service with
`docker compose down`. The `redaxa-hf` volume keeps the weights for future runs.

To skip the model download, put `REDAXA_CONFIG=regex-only.json` in a `.env`
file at the repository root. Remove that line to restore the model. For offline
inference with cached weights, set `HF_HUB_OFFLINE=1` in the same file.
Apply changes with `docker compose up -d`.

For a [custom configuration](#configuration-and-policies), save your JSON as
`config.json` and add a `docker-compose.override.yml` alongside it in the
repository root. Compose loads the override automatically on `docker compose up -d`.

```yaml
services:
  recognizer:
    environment:
      REDAXA_CONFIG: /app/config.json
    volumes:
      - ./config.json:/app/config.json:ro
```

To run from source or try the browser inspector, see [Development](#development).

## HTTP contract

Open [Swagger UI](http://127.0.0.1:8001/docs) or check `GET /health` after startup.
The single-text POST routes accept JSON with up to 250,000 Unicode code points in `text`.

```sh
curl -s http://127.0.0.1:8001/v1/detect -H 'Content-Type: application/json' -d '{"text":"BSN 123456782"}'
curl -s http://127.0.0.1:8001/v1/mask -H 'Content-Type: application/json' -d '{"text":"BSN 123456782","strategy":"redact"}'
```

`POST /v1/detect` returns the following response with the rules-only configuration.
The model may contribute additional labels.

```json
{"entities":[{"label":"BSN","original_label":"BSN","start":4,"end":13,"value":"123456782","source":"regex","confidence":null}]}
```

`POST /v1/mask` returns only `{"text":"BSN [REDACTED]"}` for the redaction example.
Omit `strategy` to use the configured default. Invalid requests return 422 and
detector or masking failures return 503 without the submitted text.

### Batches and policy decisions

The following JSON routes are **internal**. Only the trusted gateway should be
able to reach them. This service does not authenticate callers. The gateway must
reject user-supplied policy overrides, select the authorized policy itself and
enforce body-size limits before JSON parsing. Do not log bodies, raw values or
decisions. A successful `allow` or `detect` can return the original content.

| POST | Body | Response |
| --- | --- | --- |
| `/v1/detect/batch` | `texts`, optional `entities` | `{"results":[{"entities":[...]}]}` |
| `/v1/mask/batch` | `texts`, optional `entities` and `strategy` | `{"results":[{"text":"..."}]}` |
| `/v1/guard` | `text`, `target`, optional `destination` (string or null) and `policy` | One SDK v1 decision |
| `/v1/guard/batch` | Same as guard with `texts` instead of `text` | `{"results":[...]}` of decisions |
| `/v1/guard/document` | `text` and optional `policy` | `decision` for target `document` and `spans` for human review, without matched values. Denials return no spans. |
| `/v1/policy/validate` | Policy object directly, not wrapped in `policy` | `{"valid":true}` or HTTP 422 |

Guard requires a nonempty text. Batches take 1–100 nonempty strings, **250,000
Unicode code points total**. Results follow input order. Each text has its own
offsets, counts and numbering. Detect/mask use the same selection and masking
rules as their single counterparts. Invalid input returns 422; processing failure
returns 503 for the whole call, never partial results. Fail closed on either:
do not forward the input. A policy denial is a successful decision for one text.

Example `POST /v1/guard` body and response:

```json
{"text":"BSN 123456782","target":"tool.input","destination":"crm","policy":{"version":1,"policies":[{"name":"deny-id","targets":["tool.input"],"entities":["BSN"],"action":"block"}]}}
```

```json
{"action":"block","content":null,"entity_counts":{"BSN":1},"policy_name":"deny-id","reason_code":"policy_denied"}
```

The SDK default policy is `{"version":1,"policies":[]}`. Both fields have
these defaults. No SDK installation, policy store or network lookup is needed.
Policy and rule objects reject extra fields.

- Up to 128 ordered rules. Each requires `name` (1–128 characters), `targets`
  (1–32 entries) and `action`. Targets: `agent.input`, `agent.output`,
  `model.input`, `model.output`, `tool.input`, `tool.output`, `memory.read`,
  `memory.write`, `retrieval.output`, `vectorstore.write`, `subagent.input`,
  `telemetry`, `document`.
- `destinations` and `entities` default to the string `"*"` (any), or accept
  arrays of up to 128 exact, case-sensitive strings. Empty arrays match nothing.
  Destinations are 1–256 characters, including the request destination when
  non-null. Entity names are 1–128 characters. `strategy` is `label` (default),
  `numbered` or `redact`.
- First matching rule **per finding** wins. Unmatched findings are masked, or
  redacted for `telemetry`, independently of server masking exclusions and
  replacements. `block` or `drop` denies the whole text; counts include all
  findings. Otherwise the strongest action wins (`redact` > `mask` > `detect`
  > `allow`), with the first finding breaking ties. Only masked/redacted spans
  participate in unions. Redaction anywhere in a union promotes the winning
  rule to `redact`. `reason_code` is null on success. No findings means
  `allow` with policy name `default`.

### Document Processing handoff

Fetch the extraction job's `document.md` artifact. Decode the original bytes with
UTF-8 and submit the entire string as `text`. Retain line endings, whitespace,
Markdown syntax, HTML and Unicode normalization. Offsets are half-open Unicode
code point ranges in that string, identical to the indexing used in
`metadata.json`. Every result satisfies `text[start:end] == value`. A range
intersects an anchor when `start < anchor_end and anchor_start < end`.
Keep original offsets for mapping to the PDF. Replacements can change lengths.
For inputs above the HTTP limit, use the Python API on the complete string.

## Python API

Install the base package for rules and masking. Include the `model` extra for
local GLiNER2. Create one recognizer per process and reuse it.

```python
from redaxa_recognizer import MaskPolicy, Recognizer, Settings, mask

engine = Recognizer(Settings(model=None))  # use Recognizer() for the full pipeline
text = "**a@example.nl** and a@example.nl"
findings = engine.detect(text)
assert mask(text, findings, MaskPolicy(strategy="numbered")) == "**[EMAIL_1]** and [EMAIL_1]"
assert engine.sanitize(text) == "**[EMAIL]** and [EMAIL]"

async def before_export(message: str) -> str:
    return await engine.asanitize(message)
```

Use `adetect` and `asanitize` in async programs. They offload blocking work to a
thread. Inference is serialized per model instance and batches overlapping word
windows internally. Each server worker holds its own model. Benchmark on
representative documents before increasing concurrency. For latency-sensitive
hooks, bound queued work and decide whether the coverage of rules alone suffices.
Drop or quarantine failed events instead of exporting the input on errors.

## Configuration and policies

`REDAXA_CONFIG` points to a JSON file read at startup. The example below
narrows the label and rule sets. Omitted fields use the defaults in
[ModelSettings](src/redaxa_recognizer/model.py) and [Settings](src/redaxa_recognizer/pipeline.py).

```json
{
  "model": {
    "checkpoint": "fastino/gliner2-privacy-filter-PII-multi",
    "revision": "bb79244e189b0b5ae62b0abe00922b5931800864",
    "device": "cpu",
    "labels": ["person", "email", "address", "phone_number"],
    "threshold": 0.45,
    "chunk_size": 256,
    "chunk_overlap": 48,
    "batch_size": 4
  },
  "rules": ["bsn", "email", "phone", "kvk", "iban"],
  "aliases": {"phone_number": "PHONE", "person": "PERSON"},
  "thresholds": {"PERSON": 0.65},
  "masking": {
    "strategy": "numbered",
    "exclude": ["KVK"],
    "replacements": {"IBAN": "[ACCOUNT]"}
  }
}
```

- Set `model` to `null` to disable GLiNER2 or `rules` to `[]` for model-only inference.
  Use a compatible local checkpoint directory without a revision, or a Hub ID
  with an optional revision to pin tokenizer and weights. Supply the labels
  appropriate to that checkpoint. The default revision follows the repository.
- Labels are uppercased with spaces and hyphens converted to underscores.
  An alias maps an exact raw label to its output name. Providing an alias map
  replaces the default `phone_number` → `PHONE` mapping. The model threshold
  is the inference floor. Per-label thresholds can further filter scored results.
  Deterministic findings have no confidence score.
- Equal offsets and normalized label produce one finding. Highest confidence
  wins, followed by rule precedence on ties and stable lexical tie breaking.
  Different labels and partially overlapping spans remain available for review.
- All detected labels are masked by default. Exclude normalized labels by
  policy when appropriate, for example public business identifiers. A different
  sensitive finding at the same location still masks it. Masking validates
  all spans and unions intersecting sensitive ranges. The widest member names
  the union, with earlier starts and then regex preferred on ties.
- `redact` always inserts `[REDACTED]`. `label` inserts `[PERSON]` and similar
  placeholders. `numbered` assigns a request-local number per label and exact
  original value. Fixed replacements override label and numbered placeholders.
  Characters outside the selected ranges are copied unchanged. Syntax inside
  a detected span is replaced along with it. Sanitize HTML separately before display.

### Deterministic rules

| Rule | Label | Checks |
| --- | --- | --- |
| `secrets` | API_KEY, ACCESS_TOKEN, PASSWORD, SECRET | Assignment fields, Bearer/Basic, selected prefixed tokens and JWT shapes; value only, not field or quotes |
| `bsn` | BSN | [11-proef](https://arthurdejong.org/python-stdnum/doc/2.1/stdnum.nl.bsn), nonzero, nine digits or eight with a BSN cue; suppress explicit trace, order and similar log ID assignments |
| `postal_code` | POSTAL_CODE | Four digits and two letters, nonzero first digit; reserved pairs excluded, ambiguous units and common words require a postcode cue |
| `date_of_birth` | DATE_OF_BIRTH | Dutch/English birth cue and valid ISO or day-first numeric date from 1900 through today |
| `phone` | PHONE | libphonenumber matching and Dutch region validation, including mobile and international notation |
| `iban` | IBAN | Dutch format, including nonbreaking spaces, length and IBAN mod 97 |
| `kvk` | KVK | [Eight digits](https://www.kvk.nl/over-het-handelsregister/kvk-nummer-alles-wat-je-moet-weten/) optionally grouped in pairs with a KVK or Kamer van Koophandel cue, including JSON fields |
| `btw` | BTW_ID | [Dutch VAT format](https://www.belastingdienst.nl/wps/wcm/connect/nl/btw/content/btw-identificatienummer-en-omzetbelastingnummer) and [legacy or current checksum](https://arthurdejong.org/python-stdnum/doc/2.1/stdnum.nl.btw) |
| `email` | EMAIL | Common unquoted mailboxes and domain label checks |
| `url` | URL | HTTP(S) or www prefix, parsed host and port, surrounding punctuation trimmed |
| `ip` | IP_ADDRESS | IPv4 or IPv6 parsed by Python's ipaddress module |

These checks do not establish assignment or ownership. Model predictions are
independent of rule validation. Both paths can miss or misclassify information.
The secret heuristics skip placeholders, short values (under 6 characters for
passwords or 12 otherwise) and low-diversity values; they are not a credential
validator. Explicit rule allowlists must include new rules to enable them.
Evaluate representative Dutch and English samples before relying on masking.
Keep the unauthenticated service on a trusted network behind access controls and
request-size limits. Disable request and response body logging. Detection results
contain raw sensitive data and even masked outputs may retain identifying context.

## Development

### Run from source

Stop the Compose service first if it is using port 8001.
Use Python 3.12 and uv. From the repository root, start a single worker on port
8001 so Document Processing can continue using port 8000.

```sh
uv run --locked --extra api --extra model uvicorn redaxa_recognizer.api:create_app --factory --port 8001 --no-access-log
```

By default startup loads [Fastino's multilingual GLiNER2 PII checkpoint](https://huggingface.co/fastino/gliner2-privacy-filter-PII-multi).
Allow time for about 1.2 GB of weights on first use. Set `HF_HOME` to choose a
persistent cache. Set `HF_HUB_OFFLINE=1` after populating it for offline use.
A load failure stops startup. To run just the rules without installing Torch,
set `REDAXA_CONFIG=regex-only.json` in your environment and omit `--extra model`.
In PowerShell use `$env:REDAXA_CONFIG = "regex-only.json"` and clear it with
`Remove-Item Env:REDAXA_CONFIG` to restore the default.

### Local inspector

From a checkout, run the inspector in place of the API command above. It serves
the same API and a browser UI at [http://127.0.0.1:8001/](http://127.0.0.1:8001/).

```sh
uv run --locked --extra api --extra model python -m devtools
```

For a quick start without model weights, use
`uv run --locked --extra api python -m devtools --rules-only`. This flag
uses the built-in rules and skips the configuration file. Both commands accept
`--port 8002` if port 8001 is occupied. No front-end install is required.

The page analyzes a synthetic Dutch example on load. Paste text or open a
UTF-8 `.txt` or `.md` file and choose **Analyze text** (Ctrl/⌘ + Enter).
Unedited files preserve their original line endings for offset checks. The
browser normalizes line endings to LF when editing or pasting.

- Select a row or highlight for the original label, Unicode range and score.
  Dotted underlines mark overlapping findings. Click repeatedly to cycle through them.
- Filter by source or entity type to narrow the list and highlights. The inspector
  shows the same deduplicated findings as `/v1/detect`. A dash means no model score.
- Switch masking strategies without running detection again. **Copy** copies
  the masked output. Display filters never remove entities from the masking policy.

The inspector binds to loopback, displays input as plain text and keeps no
history. Use **Clear** to remove the current text and results. The production API,
wheel and Docker image omit the inspector.

### Tests and linting

```sh
uv run --locked pytest
uv run --locked ruff check src tests devtools
uv run --locked ruff format --check src tests devtools
node --test devtools/tests/spans.test.mjs
```

Run `uv run --locked python tests/test_quality.py` for the synthetic, rules-only
NL/EN regression set. It prints aggregates only. A true positive must match the
label and both Unicode offsets exactly. Counts are pooled per language, including
negative log and prompt cases. These are development examples, not a production
accuracy estimate. Both remaining misses are birth dates with written month names.

| Language | Cases | Previous F1 | TP / FP / FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| NL | 22 | 0.485 | 19 / 0 / 1 | 1.000 | 0.950 | 0.974 |
| EN | 23 | 0.312 | 18 / 0 / 1 | 1.000 | 0.947 | 0.973 |

Set `RUN_MODEL_TESTS=1` and run `uv run --locked --extra model pytest` for the
checkpoint smoke test, including long-document offsets. The default suite uses
synthetic inputs with a model double and runs without downloading weights.

For a new detector, implement `detect(text) -> Iterable[Entity]` and pass it via
`Recognizer(settings, extra=[detector])`. Disable the built-in model when
substituting another backend. Keep model-specific regression cases separate
from deterministic rule and policy tests so revisions can be evaluated against
the same input spans.

### Selecting classes

Pass an optional nonempty JSON array of normalized labels as
`entities` to either text endpoint.
For example, `{"text":"a@b.nl","entities":["EMAIL"]}`. This filters findings before
masking, preserves server exclusions and leaves all unselected classes visible.
Labels are case-sensitive. A typo can leave sensitive data exposed. Omit the
field to use every detector. The filter does not reduce model execution time.
