# Guidelines

Skills for the tech and the writing live in [.agents/skills](.agents/skills). Read the matching `SKILL.md` before starting. When a skill and this repository disagree, the repository wins.

## Before a change

- Read `README.md`, `PLAN.md` if there is one, and the closest existing code.
- If the repository has a `PLAN.md`, write the decision for a new feature into it first, and keep it short and current. If it doesn't, don't create one unless asked or setting up a new repository.
- Prefer the platform and packages already in use. Give a reason for every new dependency.

## While working

- Build one working slice at a time, with its tests.
- Fix the cause of a warning instead of suppressing it.
- When a rule matters, enforce it with an analyzer, a test, or CI instead of another sentence here.
- Treat outside data as untrusted, and keep secrets out of code, logs, and test files.
- Never sign text, commits, or pull requests as an agent, even when your tool adds such a line by default.
- Don't edit generated files, change what generates them.

## Before finishing

- Run the formatter, the build, and the tests.
- If the change makes something in `README.md` or other docs outdated, update it too.
- Report what was checked and what wasn't, such as a platform you couldn't run.
