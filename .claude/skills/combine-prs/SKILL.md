---
name: combine-prs
description: Use when several open pull requests should go in together as one tested pull request.
---

# Combine open pull requests

Eric can then merge everything with one word. This doesn't merge anything into `main`.

```bash
git fetch -q origin
git checkout -b claude/<your-thread>-<number>-preview origin/main
for n in <numbers, lowest first>; do
  git fetch -q origin "pull/$n/head" && git merge --no-ff --no-edit FETCH_HEAD || { echo "conflict in #$n"; break; }
done
```

- Use a new branch name each time, so you never have to force-push. It must end in `-preview`,
  or GitHub doesn't keep the Windows installer as a download.
- Only take pull requests with green checks. Leave out ones that are paused or waiting on Eric.
- On a conflict, resolve it, commit, and run the loop again from the next number.
  `docs/BACKLOG.md` and `web/explain.py` clash most, and usually both sides should stay.
- Then run everything on the combined code, since two clean merges can still break each other:

```bash
pytest -q --no-header 2>&1 | tail -15
ruff check . && ruff format --check . && bandit -r src -ll -q
```

- Open one pull request to `main`. List the numbers in it, what was tested, and what wasn't.
  Ask Eric to use a merge commit, so GitHub marks the others as merged too.
- Eric saying "merge" covers that one pull request, not the next one.
