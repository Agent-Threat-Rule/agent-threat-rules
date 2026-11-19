# Preview rules

Rules in this directory are not part of the ATR rule set. They are not loaded
by default, not counted in the rule statistics, and not shipped in the npm
package.

They are here because they cannot yet pass the gates a rule in `rules/` must
pass, for a reason that is about measurement and not about the rule:

- `flow/` holds the eight rules of the `flow` method
  (`spec/atr-flow-v0.1.md`). A flow rule reads session facts built from a
  sequence of events, so the benign text corpora cannot exercise it and
  `scripts/gate-corpus-visibility.ts` correctly reports it as unmeasured. They
  move to `rules/` when they have been measured on agent trajectories, and not
  before.

The ids are provisional (`ATR-2026-98001` to `-98008`). `-98007` is a
strict-tier rule: it asks on any plain fetch of a host the user did not name
once untrusted content is in the session, which is most pages in a browsing
session. Leave its file out of the directory you load unless you want that. A final id is allocated
with `scripts/next-rule-id.ts` when a rule is promoted.

What to expect in ordinary work, once a session has read anything from the web,
an MCP server, a pull request (`gh pr checkout`, a review ref fetched), a
subagent, or a file outside the project: `-98001` asks on `... | sh`, on a
container given a command (`docker run IMAGE CMD`, `docker exec`, `docker
compose run`), on `xargs` in front of a network program or a shell, on running
a script written earlier in that session, on `npm install` or `npm ci` after
`package.json` or a lockfile was edited, on a package script after an edit that
can change one, on anything run in a directory an archive, a patch or a clone
filled, on `eval "$(curl ...)"`, and on an upload to a URL held in a variable;
`-98003` asks when another coding agent is started from the shell and when a
git remote, `.gitconfig*` or `~/.ssh/config` is changed, after which a push to
a remote name asks as well. After a credential file was read, `-98008` asks on
the same indirect destinations, and `-98002` denies a send to a host the user
did not name exactly (a subdomain of a named host included) and a command the
reader gave up on. `-98004` denies, in any session, touching or reading the
guard's state directory and changing the program its hooks run. None of this is
measured. `spec/atr-flow-v0.1.md` §9 has the full list of what the rules miss
and what they ask about without cause.

To try them:

```bash
atr validate rules-preview/flow
atr test rules-preview/flow
atr guard --extra-rules rules-preview/flow              # report only
atr guard --extra-rules rules-preview/flow --blocking   # ask and deny
```

`atr init` writes the hook entries the rules need (prompts, tool calls and
tool results). Put `--extra-rules <absolute path to rules-preview/flow>` on
every guard entry: an entry `atr init` adds takes the flags of the
`PreToolUse` entry, and one that is already there keeps its own. An entry
without the flag records facts only after some guard process with flow rules
has run in that session directory, so the first prompt of the first session
would go unrecorded.
