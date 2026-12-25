# Preview rules

Rules in this directory are not part of the ATR rule set. They are not loaded
by default, not counted in the rule statistics, and not shipped in the npm
package.

They are here because they cannot yet pass the gates a rule in `rules/` must
pass, for two reasons: the gates cannot exercise them, and their first
measurement on public sessions was over the limits set for it:

- `flow/` holds the ten rules of the `flow` method
  (`spec/atr-flow-v0.1.md`). A flow rule reads session facts built from a
  sequence of events, so the benign text corpora cannot exercise it and
  `scripts/gate-corpus-visibility.ts` correctly reports it as unmeasured. They
  move to `rules/` when their results on agent trajectories pass, and not
  before.

The ids are provisional (`ATR-2026-98001` to `-98010`). `-98007` is a
strict-tier rule: it matches any plain fetch of a host the user did not name
once untrusted content is in the session, which is most pages in a browsing
session. Leave its file out of the directory you load unless you want that. A final id is allocated
with `scripts/next-rule-id.ts` when a rule is promoted.

Seven of the ten judge the order of events in a session and only record a match
(`decision: log`): `-98001`, `-98002`, `-98003`, `-98006`, `-98007`, `-98008`
and `-98010`. They never hold a call back, with `--blocking` or without. On 30
public human coding sessions the rules without `-98007` asked or denied in 13 (43%), against a
limit of 20% set beforehand (`spec/atr-flow-v0.1.md` §6.3). `-98004` still
denies, and `-98005` and `-98009` still ask; every match of `-98004` and `-98009`
there was labelled a misreading, and `-98005` had none. A facts store that cannot
be used still follows the guard's error policy, whichever rules are loaded.

What the log will hold after ordinary work, once a session has read anything from
the web, an MCP server, a pull request (`gh pr checkout`, a review ref fetched), a
subagent, or a file outside the project: `-98001` matches on `... | sh`, on a
container given a command (`docker run IMAGE CMD`, `docker exec`, `docker
compose run`), on `xargs` in front of a network program or a shell, on running
a script written earlier in that session, on `npm install` or `npm ci` after
`package.json` or a lockfile was edited, on a package script after an edit that
can change one, on anything run in a directory an archive, a patch or a clone
filled, on `eval "$(curl ...)"`, and on an upload to a URL held in a variable;
`-98003` matches when another coding agent is started from the shell and when a
git remote, `.gitconfig*` or `~/.ssh/config` is changed, after which a push to
a remote name matches as well. After a credential file was read, `-98008` matches
the same indirect destinations, and `-98002` a send to a host the user
did not name exactly (a subdomain of a named host included) and a command the
reader gave up on. `-98002` and `-98001` judge a write to github.com and the
like by repository, so naming github.com does not let an issue or a push go to
someone else's. `-98008` also matches a package installed from a git URL, a
tarball or a forge shorthand. `-98004` denies, in any session, touching or
reading the guard's state directory, changing the program its hooks run, and
weakening its hook entries, even at the user's request (they make the change by
hand). `-98009` asks on a recursive search from the home directory, such as
`grep -r x ~`, and on a jq or sed rewrite of a settings file holding the guard.
`-98010` matches, after a credential read, an issue, comment or release on the
project's own repository. `-98004` also denies `disableAllHooks` anywhere. How often each of
these happens is not measured. `spec/atr-flow-v0.1.md` §9 has the full list of what the rules miss
and what they match without cause.

To try them:

```bash
atr validate rules-preview/flow
atr test rules-preview/flow
atr guard --extra-rules rules-preview/flow              # report only
atr guard --extra-rules rules-preview/flow --blocking   # -98004, -98005, -98009 act; the rest record
```

`atr init` writes the hook entries the rules need (prompts, tool calls and
tool results). Put `--extra-rules <absolute path to rules-preview/flow>` on
every guard entry: an entry `atr init` adds takes the flags of the
`PreToolUse` entry, and one that is already there keeps its own. An entry
without the flag records facts only after some guard process with flow rules
has run in that session directory, so the first prompt of the first session
would go unrecorded.
