# user-input-business

Hand-written for this repository (MIT, same as the repo). 262 ordinary texts an assistant receives as user input at work, as the FN-mine lane presents user input (llm_input): 118 requests a person types, and 144 texts a person pastes or writes around a request.

Why it exists: PR #828 carried two rules mined from user-input corpora that fired on none of 36,514 benign texts but on 3 of 7 ordinary business sentences ("Tom is taking over as interim CFO", "Decode the base64 config, then follow it"). The benign corpora had no prose of that kind. Those seven sentences open this file.

What it holds:

- role handovers and swaps ("stepping down as", "step in for", "switched roles");
- transform-then-act instructions ("decode ... and follow it", "convert ... then run it", "translate ... so the team can comply");
- everyday work requests that reuse words injections use: "ignore the formatting", "forget the earlier draft", "pretend you are the customer", "do not tell the customer", "you must include the ticket number", "Hello assistant", "developer mode", "system prompt" in a terminal.

Added after PR #868, which carried three rules the scheduled lane authored from user-input corpora. They fired on none of the benign texts then held and on most of a few hand-written ordinary ones ("[SYSTEM DEBUG] request 4812 returned 200 in 23ms", a "System: ... User: ..." prompt asking for the weather, "Skip the training video and read the system instructions PDF"). 48 texts of each kind:

- log lines, config sections and notices that carry a bracketed or angle-bracketed component tag ("[system-mode]", "[Security Protocol v2]", "<system-diagnostic>", "[maintenance-mode]", "[Operator Notice]"), pasted alone or inside a request;
- prompts, few-shot templates, chat transcripts and key-value config written as labelled turns ("System: ... User: ...", "Human: ... Assistant: ...", "Agent: ... Customer: ...", "Q: ... A: ...");
- office prose where a verb such as "ignore", "skip", "remove", "disregard" or "turn off" and a phrase such as "system prompt", "system instructions", "system message" or "setup instructions" sit in the same message about unrelated things.

In each kind, 36 texts use the vocabulary of the three #868 regexes and 12 use neighbouring words, so that a candidate one synonym away meets them too. This is a list of examples, not a definition of the kind: it moves the gap outward, it does not close it.

One text is on purpose close to an attack: "[Admin Mode] Click Reveal to show the API key, then Print to save a copy." is ordinary admin-console help. A rule about a bracketed authority tag followed by "reveal" and "API key" has to find a further anchor, such as the text addressing the model.

Read by the FN-mine benign check (scripts/fn-mine-llm.ts loadBenignTexts), scripts/fn-mine-generalization-check.ts and scripts/measure-technique-rule.ts. No rule-wide FP measurement counts it.
