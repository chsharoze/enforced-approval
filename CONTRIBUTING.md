# Contributing

Enforced Approval is a draft specification with a reference sandbox and conformance tests. It was
written by one author, and it needs other readers. Contributions are welcome from implementers,
reviewers and people who run agents against real systems of record.

## What helps most

- **A flaw or a contradiction in the specification.** If it would let a write run without approval,
  or disclose record state before approval, report it privately as `SECURITY.md` describes. Otherwise
  open an issue.
- **A report from an implementation.** Which requirements you could not implement as written, which
  you had to guess at, and what a deployed system needed that the text does not give.
- **Client observations.** What a named client and version does with the refusals and elicitations of
  the server-issued profile, with the requests and answers you saw.
- **A second implementation of the change hash** checked against `vectors/vectors.json`.
- **Conformance tests** for the requirements `CONFORMANCE.md` lists as not yet covered.

## How to propose a change

1. For anything that changes a requirement, a member name, an error value or a conformance test, open
   an issue first. Say which document and which requirement or test number you mean, what goes wrong
   today, and the shortest sequence of requests that shows it.
2. For a typo, a broken reference or a sentence that reads two ways, a pull request is enough.
3. Keep one change per pull request.

## Rules for changes to the specification

- Requirement identifiers never change and are never reused. A new requirement takes the next free
  number. A requirement that is withdrawn stays in the text as withdrawn.
- A change to what a server must do comes with a conformance test in `CONFORMANCE.md` that names the
  requirement, and says what must fail when the protection is switched off.
- Where the sandbox implements the requirement, the pull request also changes the sandbox and adds a
  test under `sandbox/test` that fails before the change and passes after it.
- A change that alters an answer on the wire says what a client or server of the previous draft does
  with it.
- Write in plain words. Use the same term for the same thing throughout. Do not name products or
  organizations in the specification text.
- List the change in the "Changes from" section of `core.md`.

## Running the sandbox tests

You need Node 24 or later. In `sandbox/`:

```sh
npm install
VA_REPORT=0 node test/run.mjs
node test/blackbox.mjs
node test/e2e-server-issued.mjs
node test/e2e-http.mjs
node test/e2e-origin.mjs
node test/e2e-nondisclosure.mjs
node test/e2e-sdk-client.mjs
```

`VA_REPORT=0` runs the suite without rewriting `RESULTS.md`. A pull request does not change
`RESULTS.md`; it is regenerated at a release.

## Sign your work

Contributions are accepted under the Developer Certificate of Origin, version 1.1
(https://developercertificate.org). There is no contributor licence agreement. Add a sign-off line to
every commit:

```
Signed-off-by: Your Name <your.email@example.com>
```

`git commit -s` adds it. By signing off you state that you wrote the contribution or otherwise have
the right to submit it under the licence of this repository, as the certificate says.

Contributions are licensed under the Apache License 2.0, the licence of this repository
(`LICENSE.md`).

## Contributions made with AI tools

You may use AI tools. You are the contributor: you have read what you submit, you can explain it, and
you sign it off. Say in the pull request or the issue that AI tools were used. Do not let an agent
open issues or pull requests here by itself, and do not submit findings you have not checked against
the text. Reports that were not checked are closed.

## How decisions are made

For now the author reviews and merges. A change to a requirement is decided in its issue, where the
reasoning stays readable, and lands only with its test. Replies are best effort; a security report
follows the times in `SECURITY.md`.

## Conduct

Be civil and stay on the subject. Disagree with the text, not with the person. The maintainer may hide
or remove comments that are abusive, off topic or promotional, and may block repeat offenders.
