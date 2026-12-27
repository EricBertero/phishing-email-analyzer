# How this gets built

Claude does the building. Eric approves every merge. Nothing reaches `main` or gets released
without that approval.

## One work session

1. Look for an open pull request from an earlier session. If there is one, fix its failing
   checks and review comments, then stop. Only one backlog pull request is open at a time.
2. Otherwise take the first item in `BACKLOG.md` with status `todo`. Skip `needs Eric`,
   `parked` and any item that depends on unfinished work.
3. Write a failing test for the item's "done when" line, then build until it passes.
4. Run the tests and ruff locally. For a dashboard change, open the page and look at it.
5. Review the diff for bugs and for the rules in `CLAUDE.md`.
6. In the same pull request, set the item to `done` and add anything new you found to the
   backlog.
7. Open the pull request. Say what changed, how it was checked, and what Eric should look at.

If nothing is available, say what's blocking the backlog and stop. Don't invent work.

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
