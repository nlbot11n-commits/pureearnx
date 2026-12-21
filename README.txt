PUREEARNX TASK FLOW FIX

Replacement file:
- worker.js

What was fixed:
- Daily task/submission date checks now normalize task_submissions.created_at with SQLite datetime().
- This makes the daily count and completed-task detection consistent with the ISO timestamps written by the Worker.
- Task 1 is therefore excluded immediately after completion, allowing Task 2 to be selected.
- After the VIP daily limit is reached, the API returns no task and "Next tasks are available tomorrow."

No D1 schema change is required.
No wrangler.toml change is required.

Deploy:
Replace your existing worker.js with this file and deploy the Worker.
