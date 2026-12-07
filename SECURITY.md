# Reporting a problem

This is a draft specification about approval and enforcement, so flaws in it matter.

- **A flaw in the specification** (a way a conforming server would still run an unapproved or altered
  action, or two requirements that contradict each other): report it privately with the
  "Report a vulnerability" button under this repository's Security tab. If the flaw is already
  public knowledge or is a matter of wording, an ordinary issue is fine.
- **Anything that lets a write run without approval, or discloses record state before approval**,
  whether in the specification or in the sandbox: report it privately the same way. Products are built
  on this specification, so a pattern found in the sandbox can matter elsewhere.
- **Any other bug in the sandbox**: open an ordinary issue. The sandbox is a test harness with a fake
  sign-in and synthetic data and is not meant to be deployed.

Please include the draft number, the requirement identifiers involved (for example S13 or S50) and the
shortest sequence of requests that shows the problem.

A private report is acknowledged within 14 days, usually sooner. Please allow up to 90 days for a fix
before disclosing publicly; a disclosure date is agreed with you. Research done in good faith against
your own deployment or the sandbox, and reported privately, is welcome.

There is no bounty. Reports are credited in the notes of the next draft unless you ask otherwise.

## Supported versions

Draft 0.3 is the current draft. Draft 0.2 and Draft 0.1 are superseded and receive no fixes beyond the
notices below.

# Security history

- **Draft 0.2: the consumption step and the cap on approval requests.** Two defects were confirmed in
  the released Draft 0.2 sandbox. First, between verification and consumption, a decline, a denial or
  another request's consumption of the same change did not stop the write. Only two interleaved
  requests reach this; no single sequence of requests does. Draft 0.3 checks the state of the approval
  again inside the consumption transaction (S13). Second, for a covered operation with a pending
  lifetime over one hour, a context whose one-hour lock had ended stopped counting toward the cap of
  approval requests while it was still unexpired. Draft 0.3 keeps counting it (S27, S70). Three more
  defects were found during work on Draft 0.3 in sandbox code that the Draft 0.2 sandbox shares, and
  were not separately confirmed on the Draft 0.2 sandbox, so a deployment of Draft 0.2 should assume
  them: the cap for operations that are not covered miscounted covered contexts; a covered operation
  whose account allows only approver types that the server-issued profile cannot give did not refuse
  every request (S66); and a stored approval whose approver type the account later stopped allowing
  still answered differently from no approval (S85). A deployment of Draft 0.2 should move to Draft
  0.3. Draft 0.2 remains published as it was released.

- **Draft 0.1: a refusal could disclose record state to the agent.** The fix is specified in Draft 0.2. The sandbox implements and tests the parts of S60 to S80 that apply to it (S60 to S73 and S76 to S80), for operations that are not covered and for covered operations; it does not implement S74 (a permission source outside the server) or S75 (sign-in performed by a proxy) (see Section 12 of `core.md`). The "Changes
  from Draft 0.1" section of `core.md` says what leaked, who is affected and what an implementation of
  Draft 0.1 should do until it moves to Draft 0.2. Draft 0.1 remains published as it was released.
