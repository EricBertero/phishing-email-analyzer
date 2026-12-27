# How this gets built

Agents do the building and Eric approves every merge. Nothing reaches `main` or gets released
without that approval. [TEAM.md](TEAM.md) says who owns what.

## One work session

1. Look at your own open pull requests, oldest first. Fix failing checks, conflicts and review
   comments before anything new.
2. Take the first item in `BACKLOG.md` with your name on it and status `todo`. Skip
   any item that depends on work that isn't finished.
3. Start a branch from the latest `main`, or from your newest open pull request if you have
   one (see Stacks). Write a failing test for the item's "done when" line, then build until it
   passes.
4. Run the tests and ruff locally. For a dashboard change, open the page and look at it.
5. If the change touches code, dependencies or workflows, have `security-reviewer` check it.
   If it changes behavior, have `qa-tester` check it too. Fix what they find.
6. In the same pull request, set the item to `done`. Edit only your own rows in the backlog,
   and add new items at the end of their phase. So two leads never pick the same ID, new
   ones start at 101 for threat intel, 201 for detection, 301 for design, 401 for product
   information and 501 for engineering.
7. Open the pull request. Say what changed, how it was checked, what the reviewers found, and
   what Eric should look at.

If `main` changed under you, merge it into your branch. If nothing is available, say what's
blocking you and stop. Don't invent work.

## Stacks

Work goes on overnight and Eric merges in the morning, so a lead can build on their own
finished work before it's merged.

- There's no limit on open pull requests. Only build on a finished one with green checks.
- Every pull request targets `main`, never another branch. Merged into another branch, the
  work wouldn't reach `main`.
- Write "Depends on #12" at the top of the description. Until #12 is merged, the page also
  shows its changes, so link to the comparison with only yours:
  `https://github.com/EricBertero/phishing-email-analyzer/compare/<branch below>...<your branch>`.
- To correct an earlier pull request, fix it on its own branch. Then merge that branch into
  the next one, and so on up. Don't copy the fix, rebase or force-push.
- After one is merged, merge `main` into the next one so its checks run again.
- If one is closed without merging, stop and ask Eric what to do with the ones built on it.
- Before you finish, test-merge your branch with the other leads' open branches. Whoever has
  the higher number fixes the conflict, by merging the lower one into their branch.

Eric merges in number order unless a description says otherwise, always with "Create a merge
commit". Squashing makes the next pull request conflict with changes it already has.

## Checks on every pull request

CI runs the style checks, the tests on Python 3.12 to 3.14 with a coverage floor, and a clean
install of the built package. Security runs Bandit and pip-audit, and repeats every
Monday on `main`. CodeQL runs only while the repo is public. Dependabot proposes library
updates weekly.

Never skip a test or lower a limit to get a green check. An ignored vulnerability needs a
comment that says why it can't be reached.

## Releases

Change `__version__` in `src/phishanalyzer/__init__.py` in a pull request. When Eric merges
it, `release.yml` tests, builds, tags and publishes a GitHub release with the Windows installer.
No version change means no release. The installed app looks for a new release once a day and
links to it on Home.

The Windows installer comes from `windows-app.yml`. Its libraries have fixed versions, so after
changing the ones in `pyproject.toml`, make the list again:

```bash
printf 'hatchling\neditables\n' > /tmp/build.in
uv pip compile -q --generate-hashes --no-annotate --python-platform windows --python-version 3.13 \
  --extra dev --extra windows pyproject.toml /tmp/build.in -o packaging/requirements-windows.txt \
  --custom-compile-command "see docs/PROCESS.md"
```

## Only Eric decides

- Pricing, licensing, legal text and anything that costs money
- Reopening a decision in `BACKLOG.md`
- Accounts and keys with Google, Microsoft or a threat-intel provider
- Testing on a real person's mailbox
