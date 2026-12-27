# Who does what

The project runs like a small product company. Eric owns it and decides. A coordinator keeps
the work moving in the project chat. Five leads each own one area in their own thread.

```
Eric: goals, money, legal, merges
└── Coordinator: priorities, hand-offs, updates to Eric
    ├── Threat intel lead ......... threat-intel-analyst
    ├── Detection lead ............ detection-engineer
    ├── Design lead ............... product-designer
    ├── Product information lead .. product-writer
    └── Engineering lead .......... app-engineer
        Review for every lead ..... security-reviewer, qa-tester
```

The names on the right are agents in `.claude/agents/`. A lead reads its own agent's file and
works by it. The two reviewers are started fresh for each pull request, so the one who wrote
the change never approves it.

## Areas

| Lead | Owns these files | Success looks like |
|---|---|---|
| Threat intel | `intel/`, `analyzers/intel.py`, `docs/THREAT_INTEL.md` | More real threats recognized, almost no normal sites flagged, every source allowed in a paid product |
| Detection | the other `analyzers/`, `parsing/`, `scoring.py`, `data/`, the benchmark | Higher catch rate without more false alarms |
| Design | `web/templates/`, `web/static/`, `reporting/templates/` | A non-technical person knows what to do on every screen |
| Product information | `README.md`, `docs/PRODUCT.md`, customer guides, website text | People understand what it does, and every claim is true |
| Engineering | everything else, including storage, mailbox connections, installer, `.github/` and `docs/PROCESS.md` | It installs, updates and never loses mail |

If you need a change in someone else's files, ask that lead. A small change that your item
can't work without is fine if you name it in the pull request.
