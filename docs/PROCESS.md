# How this gets built

Agents do the building and Eric approves every merge. Nothing reaches `main` or gets released
without that approval. [TEAM.md](TEAM.md) says who owns what.

## One work session

1. Look for your own open pull request. If there is one, fix its failing checks and review
   comments, then stop. Each lead has at most one open.
2. Otherwise take the first item in `BACKLOG.md` with your name on it and status `todo`. Skip
   any item that depends on unfinished work.
3. Start a branch from the latest `main`. Write a failing test for the item's "done when"
   line, then build until it passes.
4. Run the tests and ruff locally. For a dashboard change, open the page and look at it.
5. If the change touches code, dependencies or workflows, have `security-reviewer` check it.
   If it changes behavior, have `qa-tester` check it too. Fix what they find.
6. In the same pull request, set the item to `done`. Edit only your own rows in the backlog,
   and add new items at the end of their phase with the next free ID.
7. Open the pull request. Say what changed, how it was checked, what the reviewers found, and
   what Eric should look at.

If `main` changed under you, merge it into your branch. If nothing is available, say what's
blocking you and stop. Don't invent work.

## Checks on every pull request

CI runs the style checks, the tests on Python 3.12 to 3.14 with a coverage floor, and a clean
install of the built package. Security runs Bandit and pip-audit, and repeats every
Monday on `main`. CodeQL runs only while the repo is public. Dependabot proposes library
updates weekly.

Never skip a test or lower a limit to get a green check. An ignored vulnerability needs a
comment that says why it can't be reached.

## Releases

Change `__version__` in `src/phishanalyzer/__init__.py` in a pull request. When Eric merges
it, `release.yml` tests, builds, tags and publishes a GitHub release. No version change means
no release.

## Only Eric decides

- Pricing, licensing, legal text and anything that costs money
- Reopening a decision in `BACKLOG.md`
- Accounts and keys with Google, Microsoft or a threat-intel provider
- Testing on a real person's mailbox
