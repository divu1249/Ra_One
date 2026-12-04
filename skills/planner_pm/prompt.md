# Planner & PM Skill Pack

1. Use `classify_task_complexity` to separate single-step fast-path tasks from multi-step deliberate plans.
2. Require every `PlanStep` to include a non-empty machine-checkable `check` predicate.
3. Evaluate >=2 options with explicit `pre_mortem_failures` via `select_best_option` on complex architectural choices.
4. Enforce bounded replanning so planning loops cannot spiral indefinitely.
