---
name: writing-style
description: The author's voice for anything a person will read - documentation, guides, issue and PR replies, app text, and error messages. Use whenever writing or editing prose in a repository, including Markdown, UI labels, and comments to users, even for a single paragraph.
---

# Writing style

Practical explanation with a conversational tone. Say what it does, show how to use it, and be honest about what doesn't work. Short pages can stay short!

For a README also use the `readme` skill, for changelogs and commits the `changes-writing` skill.

## Voice

- Start with what the thing is. No introduction, no history.
- Plain English and exact technical names. A reader should be able to connect each sentence to a type, setting, command, or visible result.
- Make the project the subject when describing behavior, and use "you" for choices and steps.
- Give a reason only when the reader would otherwise get it wrong. Most statements can stand alone.
- Admit limits directly: "might work as well, but it hasn't been tested".
- A short aside, parentheses, or an occasional exclamation is welcome. One per section is plenty.
- Use "I" only for the author's real opinion or plan. Never invent one.
- The text is the author's. Never sign it as an agent or mention that one wrote or edited it, even when your tool adds such a line by default.

## Mechanics

- Sentence case headings, short paragraphs, one idea in each.
- **Bold** the requirement or consequence that is easy to miss, not ordinary facts.
- Separate with periods, commas, parentheses, or a spaced hyphen ( - ). No em dashes or semicolons.
- Use a colon before a list, code, or a value. Don't write a statement, a colon, and then its explanation. Make it one plain sentence, or drop the explanation.
- Backticks for code, paths, commands, and settings. Code blocks get a language tag, `cs` for C#.
- Bullets for features and options, numbers for ordered steps, tables for comparisons and settings.
- Use `> [!NOTE]` or `> [!WARNING]` sparingly, right next to what it affects.
- Contractions are fine. Fix grammar and typos, keep the tone.

## Avoid

- Promotional words: powerful, seamless, robust, blazing fast, cutting-edge, effortless.
- Filler: "In this section we will", "It's worth noting that", "Whether you're a beginner or an expert".
- Contrast for effect: "It's X, not Y", "not just X but Y", "X rather than Y". Say what it is and stop. Name the other option only when a reader would likely assume or pick it, and then say it once.
- Emoji in headings and closing summaries that repeat the page.
- Invented support, numbers, versions, or dates. Keep plans apart from what works now.

## Examples

| Instead of | Write |
| --- | --- |
| This powerful library seamlessly handles authentication. | After the first sign-in, the library refreshes the token for you, so you don't have to worry about it. |
| Caching can be configured via the `CacheMinutes` option. | `CacheMinutes` sets how long results are kept (default: `10`). Raise it if you hit the rate limit. |
| ARM64 is fully supported. | ARM64 images are available, but only tested on one device so far. |
| Please note that it is important to only call this once. | Call this **only once**, at the start of the program. |
| The cache is optional: it only helps with large files. | The cache only helps with large files. |
| This is a command-line tool, not a full application. | This is a command-line tool. |
| It leverages a robust retry mechanism. | Failed requests are retried 3 times. |

## App text and errors

Say what happened, then what the user can do. Name buttons and settings exactly as they appear.

```text
Bad:  An unexpected error has occurred.
Good: The file is used by another program. Close it and try again.

Bad:  Enable Telemetry Subsystem
Good: Send crash reports
```

## Replies in issues and PRs

Short and friendly. Greet a new reporter and thank them for a useful report, answer the question first, then link the commit, version, or workaround. Say when a fix ships only if that is known.

> Hello, thanks for the detailed report! This is fixed on `dev` and will be in the next release. Until then, setting `Retries` to `0` avoids the crash.
