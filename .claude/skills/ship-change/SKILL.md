---
name: ship-change
description: Use when a change is ready to test, review and open or update a pull request.
---

# Ship a change

`docs/PROCESS.md` has the rules. This is the short way through them without wasting tokens.

## Test

```bash
pytest -q -x --no-header tests/test_<area>.py 2>&1 | tail -20   # while building
pytest -q --no-header --cov=phishanalyzer 2>&1 | tail -15       # once, when done
ruff check . && ruff format --check .
```

After a failure, rerun only what failed (`pytest -q --lf`).

## Review

Skip both for a change that only touches documents. Start them fresh, once each:

- `security-reviewer` if code, dependencies or workflows changed
- `qa-tester` if behavior changed

Give each one the branch, the base branch, the backlog ID and the list of changed files, so it
doesn't have to search for them. Ask for problems only, not a description of the change.

If a reviewer found a problem and you fixed it, the fix needs a second look. Send that same
reviewer (with `SendMessage`, so it doesn't start over) only the diff of the fixes. Code added
after the review goes in that diff too.

## Pull request

1. Set your backlog row to `done` in the same pull request.
2. Body, in this order and in a few lines each: what it does, what changed, how it was checked,
   what the reviewers found, what Eric should look at.
3. Say plainly what you didn't test.
4. The repo is public. For a security problem that's still in `main`, don't write in a commit
   or pull request how to trigger it. Tell Eric the details in your thread.
