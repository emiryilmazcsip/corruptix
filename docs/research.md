# Research benchmark methodology

`corruptix benchmark MANIFEST --config CONFIG --json` evaluates one local dataset split in one mode. A manifest pins every report with SHA-256 and a label; the experiment config pins mode, split, repetitions, and model ID. The result records the manifest hash, config, timestamp, and per-run predictions. Manifests and configs are untrusted inputs capped at 1 MiB; fixture paths cannot escape the manifest directory.

AI-mode results also record `prompt_version`. Prompt changes should be compared on the development split before any held-out evaluation. Version 0.4.2 clarifies that an explicit supported ASan ERROR category is enough to select that diagnostic label; this prompt revision was motivated by development results where every prediction was `UNKNOWN`.

Version 0.4.3 adds allocation and free stack context to the bounded prompt and requires an evidence-linked claim for an accepted response. Compare it separately from earlier prompt versions; previous accepted results with empty claims or false missing-site labels are not evidence-grounded explanations.

Version 0.5.0 replaces free-form claim sentences with typed facts. Hybrid mode offers extracted candidate facts; AI-only mode still receives no deterministic label or candidate list. A typed claim is accepted only if its value, evidence line, and stack role match the parsed report. The free-text summary is explicitly a hypothesis and is not semantically verified. Compare runs across prompt versions separately.

Version 0.5.1 shortens the evidence and candidate lists, limits the model to one to three claims, and raises the generation cap after two local Qwen runs failed schema validation at the earlier 512-token cap. It also reports schema error locations and types without logging raw model output. Whether the local model follows the revised schema must be measured with actual runs; these changes alone do not establish model reliability.

Version 0.5.2 uses Ollama's basic JSON mode after a plain model prompt worked but complex typed requests stalled on one Windows installation. It also gives the local model up to 120 seconds of response inactivity. Corruptix still validates the full response with Pydantic and checks every typed fact against source evidence. This may trade generation reliability for more validation fallbacks; compare it separately from prior prompt versions.

Version 0.5.3 assigns the unverified-summary label in the application after Qwen returned an incompatible `summary_hypothesis` value on two Windows runs. This label is not a model claim. Claim values, evidence references, classification, and missing-information labels still undergo the existing checks. Rerun the development benchmark before comparing acceptance rates across versions.

The v0.5.0 regression fixtures are synthetic, reduced examples of stack layouts observed in the public [VEdit use-after-free log](https://github.com/HaroldZ32/VEdit/blob/main/evidence/search-uaf/02-before-red-asan.log) and [SimpleITK heap-overflow log](https://github.com/sdnewhop/dicom/blob/master/reports/SimpleITK/data/heap-buffer-overflow-asan.log). Tests also run against downloaded full logs during development, but those third-party files are not stored in this repository.

Version 0.6.0 adds `analyze FILE --ai --review-json` to join accepted typed claims with the cited line and excerpt from the same run. This packet is for human review, not a score or annotation. A [preliminary review of two public full reports](../research/real_report_review.md) records observed Windows Qwen output and semantic limitations. Independently reviewed labels and held-out real-report measurements remain outstanding.

Version 0.7.0 adds local libFuzzer run orchestration and read-only LLVM source coverage summaries. Source coverage percentages characterize one instrumented target run and must not be reported as classification accuracy or AI evidence support. The new commands do not change the existing synthetic benchmark dataset or produce research measurements by themselves.

The included development and held-out reports are **synthetic educational fixtures**. They verify the benchmark workflow and do not support claims about model reliability. For an academic study, establish independently labeled reports, freeze the held-out manifest before tuning, record the model's exact local identifier and quantization, and repeat runs under fixed hardware and model settings.

## Modes

| Mode | Classification source | AI use |
| --- | --- | --- |
| `deterministic` | ASan parser and classifier | None |
| `ai-only` | Local model response, or `UNKNOWN` on fallback | Prompt gets redacted evidence without deterministic classification |
| `hybrid` | Deterministic classifier | Model may explain, but cannot change classification |

## Metrics

- Accuracy, macro precision, macro recall, and macro F1 use the union of expected and predicted classes across all repetitions. Undefined per-class precision or recall is counted as zero.
- AI-only fallback predicts `UNKNOWN` for the overall workflow. Its regular accuracy therefore includes fallback behavior. `accepted_only_accuracy` scores accepted model responses only and is null if all responses fall back. `ai_fallback_rate`, `failure_reason_counts`, and per-run `ai_issues` expose validation and connection failures.
- Abstention rate counts `UNKNOWN` predictions. An AI-only fallback is an abstention.
- Evidence reference validity is the fraction of accepted typed AI claim references that match extracted evidence IDs; it is null when no references were accepted. Accepted typed claims also pass exact value and role checks. This metric does not establish the truth of the free-text summary.
- Unsupported claim rate remains null until human claim-support annotations exist. It is not inferred from structural validation. `research/claim_annotations.schema.json` defines a review record with an artifact hash, model and prompt version, exact claim, cited IDs, reviewer, label (`supported`, `unsupported`, or `unclear`), and rationale. `research/claim_annotations.template.json` contains no completed reviews. Obtain independent human review before scoring and keep development and held-out annotations separate.
- Mean latency includes local ingestion, parsing, and any inference call. CPU seconds are process CPU time for the experiment. Maximum observed RSS is sampled before and after cases and is not a continuous peak.
- Dedup pair accuracy compares fingerprint equality with labeled cluster equality across case pairs. It is null without at least two cluster-labeled cases.
- Repeated-run consistency is the average per-case fraction matching its most frequent prediction. It is null for one repetition.

AI-only and hybrid runs require a local Ollama model unless a provider is injected programmatically. A missing model produces fallback records; those records must not be interpreted as model performance. The bundled held-out split is public and exists to test split isolation, not to claim unbiased evaluation.
