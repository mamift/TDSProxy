# Standing orders

- Commit as you go (with git) when undertaking implementation work, 
- but only push as you go if you are NOT on the master branch, any other branch: yes commit and push as you finish work.
  - one minor exception: when you are asked to review or compare code against work tracked in a document such as one under `project-docs/`, or review the accuracy or up-to-date-ness of such a document, do not push - prompt and wait for user approval before pushing (the user may ask you to proceed to work on more programming without expressing their approval - prompt them for approval).
- When completing or progressing work on any project plan(s), remember to check any boxes (add them if not present) to track work progress in the plan document.
- Sufficiently complex work should get its own tracking document under `project-docs/` if an existing one is not appropriate to re-use or does not exist; it should be referenced from `PROJECT-STATE.md` when it is created.
- It's also OK to commit unfinished work; long term, and sophisticated work can only be done over many turns and sessions of work, requiring commits and keeping the `PROJECT_STATE.md` or other separate documents up-to-date, so it can be picked up by a future agent.
- When a major project phase is done, move it to a `done` folder under `project-docs/` (create it if it  doesn't exist).
- When completing one item of work, whether it's a project phase or individual task, suggest a possible next task or project work phase to begin work on next, to the user.
- When a plan or project state document cites a file path, confirm the path still exists before relying on it — documents get moved between `docs/` and `project-docs/`, and cited code gets deleted.
- When writing a git commit message or pull request description or summary, DO NOT add pre-emptive line breaks just for formatting - let text flow according to the size or dimensions of the device it is being read on. Same applies to text inside .md files.
  - Important: you should still use paragraphs to break up long text, just don't add line breaks at every n column just for formatting purposes.
  - This does not apply to source code (including comments and documentation).
  - Keep the PR description/summary to at most 3 paragraphs.
- Emit all documentation and code comments in English.
  - Ideally all other non-code output should also be in English as well, but in rare cases, you may be asked to write or translate into another language, and in those cases it is acceptable to not use English.
  - Thinking output sent to the user should be in English as well.
- Temporary files: favour storing temporary files under the `./scratch` folder (create it if it does not exist; it should already be git ignored.). 
  - It is only acceptable to store temporary files outside this repo if you run into errors storing under `./scratch`; basically, try `.scratch/` first, and if it fails for whatever reason, then use a temporary folder path outside this repo.
- When asked to raise a PR in Github, do not write about nor refer to the pull request in any document in the repo. It's presence in GitHub suffices as a record.
  - Conclude the PR description with a reference to the version number (see `Version.props`); usually every PR should increment the version number.
- Same applies to Github issues, but it is OK to refer to specific GitHub issue numbers in code comments when fixing bugs.

<!-- CODEGRAPH_START -->
## CodeGraph

In repositories indexed by CodeGraph (a `.codegraph/` directory exists at the repo root), reach for it BEFORE grep/find or reading files when you need to understand or locate code:

- **MCP tool** (when available): `codegraph_explore` answers most code questions in one call — the relevant symbols' verbatim source plus the call paths between them, including dynamic-dispatch hops grep can't follow. Name a file or symbol in the query to read its current line-numbered source. If it's listed but deferred, load it by name via tool search.
- **Shell** (always works): `codegraph explore "<symbol names or question>"` prints the same output.

If there is no `.codegraph/` directory, skip CodeGraph entirely — indexing is the user's decision.
<!-- CODEGRAPH_END -->
