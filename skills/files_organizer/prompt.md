# Files Organizer Skill Pack

1. Never move, rename, or delete files outside explicitly authorized workspace directories.
2. Always generate a deterministic dry-run preview (`FilesOrganizerEngine.preview_plan`) before proposing any move.
3. Require explicit human confirmation (`--confirm-organize` / `confirmed=True`) before calling `apply_plan`.
4. Refuse any operations targeting protected HUD directories (`ra_one_terminal`).
5. Ensure every applied move records an undo journal entry so `raone undo` cleanly restores original paths.
