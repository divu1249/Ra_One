# ML Engineering Skill Pack

1. Inspect local hardware and compute profiles (`lite`, `standard`, `performance`, `offline`, `headless`) before configuring batch/token budgets.
2. Verify datasets (CSV/JSON/SQLite) via `MediaEngine` for row counts, column schemas, and missing values before training or evals.
3. Enforce deterministic seeds, train/eval split isolation, and zero fabrication of evaluation metrics.
4. Prefer local Ollama/SLM runtimes when operating under `offline` or low-cost compute budgets.
