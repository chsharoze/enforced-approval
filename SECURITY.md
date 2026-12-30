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

Draft 0.4 is the current draft. Draft 0.3, Draft 0.2 and Draft 0.1 are superseded and receive no fixes
beyond the notices below.

# Security history

## Notice for the Draft 0.2 and Draft 0.3 reference sandbox

The reference sandbox released with Draft 0.2 (v0.2.0) and Draft 0.3 (v0.3.0) has the defects below, and Draft 0.3 of the signed-receipts profile has the gap in item 6. They are defects of the sandbox and of that profile's text, not of the change hash or the test vectors. Draft 0.4 fixes all of them. The sandbox is a reference for reading and testing. If you ran it in front of a real system of record, or built an issuer from the Draft 0.3 profile, update to Draft 0.4 and read "What to do" below.

1. **The checks and the write could read different arguments.** A request could carry an argument that its operation does not define, for example `set` beside `properties` on a create, or `action` on a tool that names its kind of write. The permission checks and the "Record changes" part of the approval page then described one field, record or kind of write, and the write made another. A person could so approve a change that was not the one written, and a field denied to the agent or to the approver could be written. A person's approval was still needed, and the page's raw view of the change did show every argument. Affected: v0.2.0 and v0.3.0. Fixed: the checks, the page and the write take their records, fields and kind of write from one place, an argument the operation does not use changes nothing, and the page lists every argument (S4).
2. **A write that named no field passed every check.** An update with no `properties`, or an update by query with no `set`, passed the permission and grant checks. The write then failed or changed nothing, and the approval or the grant's allowance was used up. Affected: v0.3.0. Fixed: such a request is refused as `invalid_input` before any check.
3. **Record content could affect what a read returned over MCP.** Field names that every object inherits were followed, so the content of a record could make the server leave fields out of a read. Affected: v0.3.0. Fixed.
4. **The state key could be written to the audit chain.** When an administrator changed the state key, or a settings change that named one was refused, the audit record held the key. Anyone who can read that chain could then compute `state_hash` values and guess record values behind them. Affected: v0.3.0. Fixed: a record says that the key changed, never its value.
5. **An issuer key was stored whole.** A key registered with private members, by mistake, was stored with them, so a reader of the server's store could sign receipts as that issuer. Affected: v0.3.0. Fixed: such a key is refused, at registration and at a key refresh (S26).
6. **A grant issued by an issuer did not fix the kind of write.** I3 of the signed-receipts profile listed what an issuer checks before it issues under a grant, and did not name the kind of write. A delete names no fields, so an issuer that followed I3, the sandbox's sample issuer included, issued a receipt for a delete under a grant that a person had made for updates of one field. Affected: the Draft 0.3 profile and the v0.3.0 sample issuer; any issuer built from that profile may have the same gap. Fixed: a grant records the kind of write and the object type of the change it was made from, and an issuer issues under it for no other (I3). The receipt does not carry the kind of write, so a server cannot check this for an issuer; the limit is the issuer's to keep.

### What to do

- Update to Draft 0.4.
- Replace the state key with the administrator's settings action after updating. Open approvals of covered operations then stop matching and have to be given again; grants and operations that are not covered are not affected. Hashes that were issued under the old key stay computable by anyone who holds it.
- If an issuer key was registered with private members, treat that key as disclosed: replace it at the issuer and register the new public key.
- Make issuer grants again from a change. A grant made before Draft 0.4 records no kind of write and covers updates only.

## Earlier notices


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
  0.4. Draft 0.2 remains published as it was released.

- **Draft 0.1: a refusal could disclose record state to the agent.** The fix is specified in Draft 0.2. The sandbox implements and tests the parts of S60 to S80 that apply to it (S60 to S73 and S76 to S80), for operations that are not covered and for covered operations; it does not implement S74 (a permission source outside the server) or S75 (sign-in performed by a proxy) (see Section 12 of `core.md`). The "Changes
  from Draft 0.1" section of `core.md` says what leaked, who is affected and what an implementation of
  Draft 0.1 should do until it moves to Draft 0.2. Draft 0.1 remains published as it was released.
