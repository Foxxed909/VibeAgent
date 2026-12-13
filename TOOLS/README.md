# Offline utilities

Adapted from Foxxed909/VibeHacking reporting commit 30f99a6 and benchmark commit 538088f. These standard-library utilities run locally and do not register agent actions.

From the repository root, use `python TOOLS/benchmark.py --code` for source inventory and Python compilation timings in TOOLS. No tool is executed. Exit 1 indicates a source check failure and 2 indicates invalid input.

Use `python TOOLS/sarif_export.py --report job.json` with a completed VibeAgent JSON export, or `--log-dir case-directory` with one findings.jsonl file. The exporter rejects incomplete jobs, recorded errors and mismatched finding counts. Raw JSONL carries no job status. The privacy_guard module redacts common sensitive text patterns by default. Review evidence before sharing.

Outputs default to reports/vibe.sarif, reports/vibe-junit.xml and reports/findings_summary.json. Use --sarif-out, --junit-out and --json-out for separate destinations. Keep local evidence outside published files. The optional --fail-on threshold returns 1 for matching findings. Invalid input or output errors return 2.
