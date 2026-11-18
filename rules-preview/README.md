# Preview rules

Rules in this directory are not part of the ATR rule set. They are not loaded
by default, not counted in the rule statistics, and not shipped in the npm
package.

They are here because they cannot yet pass the gates a rule in `rules/` must
pass, for a reason that is about measurement and not about the rule:

- `flow/` holds the five rules of the `flow` method
  (`spec/atr-flow-v0.1.md`). A flow rule reads session facts built from a
  sequence of events, so the benign text corpora cannot exercise it and
  `scripts/gate-corpus-visibility.ts` correctly reports it as unmeasured. They
  move to `rules/` when they have been measured on agent trajectories, and not
  before.

The ids are provisional (`ATR-2026-98001` to `-98005`). A final id is allocated
with `scripts/next-rule-id.ts` when a rule is promoted.

To try them:

```bash
atr validate rules-preview/flow
atr test rules-preview/flow
atr guard --extra-rules rules-preview/flow              # report only
atr guard --extra-rules rules-preview/flow --blocking   # ask and deny
```
