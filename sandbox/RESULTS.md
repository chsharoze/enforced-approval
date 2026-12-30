| Test | Short name | Status | Reason |
|---|---|---|---|
| 1 | Missing approval | PASS |  |
| 2 | Approval field does nothing without an approval | PASS |  |
| 3 | Approval field does nothing with an approval | PASS |  |
| 4 | Valid approval runs once | PASS |  |
| 5 | Replay | PASS |  |
| 6 | Concurrent replay | NOT AUTOMATED | 20 calls across two SQLite connections pass; synchronous in-process dispatch does not exercise simultaneous processes or every deployment instance. |
| 7 | Replay after restart and near expiry | PASS |  |
| 8 | Changed argument | PASS |  |
| 9 | Reordered members | PASS |  |
| 10 | Other tool | PASS |  |
| 11 | Other account | PASS |  |
| 12 | Other principal | PASS |  |
| 13 | Client-supplied target | PASS |  |
| 14 | Input outside the change object | PASS |  |
| 15 | Wrong audience | PASS |  |
| 16 | Times | PASS |  |
| 17 | Tampered payload | PASS |  |
| 18 | Keys | PASS |  |
| 19 | Malformed receipt fails closed | PASS |  |
| 20 | Two receipts | PASS |  |
| 21 | Unsafe input | PASS |  |
| 22 | Approver type not allowed | PASS |  |
| 23 | Issuer scope | PASS |  |
| 24 | Policy and grant are recorded as such | PASS |  |
| 25 | Grant limit | PASS |  |
| 26 | Grant terms are fixed | PASS |  |
| 27 | Counting | PASS |  |
| 28 | Execution failure | PASS |  |
| 29 | Unknown outcome | PASS |  |
| 30 | Unavailable | PASS |  |
| 31 | An approval is not a permission | PASS |  |
| 32 | No opt-out | PASS |  |
| 33 | Refusals are recorded and leak nothing | PASS |  |
| 34 | The connection cannot approve | PASS |  |
| 35 | Approved change only | PASS |  |
| 36 | Approver permission | PASS |  |
| 37 | Pending records | PASS |  |
| 38 | Settings are administrative | PASS |  |
| 39 | Key freshness | NOT AUTOMATED | Cache bounds, refresh throttling and immediate revocation pass on two connections; every instance in a deployment cannot be exercised here. |
| 40 | Issuer object and proofs | PASS |  |
| 41 | Person action and timing | PASS |  |
| 42 | Grant terms | PASS |  |
| 43 | Registered policy | PASS |  |
| 44 | Decision lookup | PASS |  |
| 45 | Stale approval | PASS |  |
| 46 | Update by query | PASS |  |
| 47 | Partial batch failure | PASS |  |
| 48 | Client decline | PASS |  |
| 49 | Denial | PASS |  |
| 50 | Create | PASS |  |
| 51 | Match | PASS |  |
| 52 | Field not covered | PASS |  |
| 53 | Limit | PASS |  |
| 54 | Expiry | PASS |  |
| 55 | Revoke | PASS |  |
| 56 | Audit type | PASS |  |
| 57 | Result text | PASS |  |
| 58 | Unclassified input | PASS |  |
| 59 | Denial and cancellation first | PASS |  |
| 60 | Session | PASS |  |
| 61 | Request forgery | PASS |  |
| 62 | Framing | NOT AUTOMATED | All page/decision headers forbid framing; actual embedding at another origin requires a browser and is not exercised in-process. |
| 63 | Transport and caching | PASS |  |
| 64 | Rendered from the stored record | PASS |  |
| 65 | Displayed to that session | PASS |  |
| 66 | Approval URL identifier | PASS |  |
| 67 | Decision page text | PASS |  |
| 68 | Authority at use | PASS |  |
| 69 | One change, one execution | PASS |  |
| 70 | One unit | PASS |  |
| 71 | Selectors | PASS |  |
| 72 | Leaf field names | PASS |  |
| 73 | Finite limits | PASS |  |
| 74 | Declines never match | PASS |  |
| 75 | Decision finality | PASS |  |
| 76 | Inert output | PASS |  |
| 77 | Sign-in | PASS |  |
| 78 | Who may view | PASS |  |
| 79 | Referrer | PASS |  |
| 80 | Shapes offered | PASS |  |
| 81 | These records | PASS |  |
| 82 | Shape is stated | PASS |  |
| 83 | Retention | PASS |  |
| 84 | Any-record warning | PASS |  |
| 85 | Undefined property | PASS |  |
| 86 | Why no grant applied | PASS |  |
| 87 | Readable pages | PASS |  |
| 88 | Grant wording | PASS |  |
| 89 | Words, not identifiers | PASS |  |
| 90 | Readable errors | PASS |  |
| 91 | Invalid input names its cause | PASS |  |
| 92 | Reason on the elicitation | PASS |  |
| 93 | Decided links | PASS |  |
| 94 | Error wording | PASS |  |
| 95 | Messages for people | PASS |  |
| 96 | Outcome pages stay true | PASS |  |
| 97 | Refusals without hash for non-readers | PASS |  |
| 98 | Keyed state and manifest hashes | PASS |  |
| 99 | Same answer for missing and existing records | PASS |  |
| 100 | No version or absent member | PASS |  |
| 101 | Conflict after approval | PASS |  |
| 102 | Signed receipts only | PASS |  |
| 103 | Rejection by record state after approval | PASS |  |
| 104 | No issuers for covered operations | PASS |  |
| 105 | Key rotation | PASS |  |
| 106 | Permission source undecided | PASS |  |
| 107 | Version token withdrawn | PASS |  |
| 108 | Missing record shown to the approver | PASS |  |
| 109 | Version 2 only | PASS |  |
| 110 | Copied record value | PASS |  |
| 111 | Refusal stable while pending | PASS |  |
| 112 | Query needs read permission | PASS |  |
| 113 | Limit does not depend on the change | PASS |  |
| 114 | Denial is stable | PASS |  |
| 115 | Cancellation is stable | PASS |  |
| 116 | Stale approval is not a write | PASS |  |
| 117 | Old approval page | PASS |  |
| 118 | Grant closes the pending record | PASS |  |
| 119 | One context under concurrency | PASS |  |
| 120 | Identical request after consumption | PASS |  |
| 121 | Repeat under a grant | PASS |  |
| 122 | Distinguishing argument | PASS |  |
| 123 | Unknown outcome | PASS |  |
| 124 | Outcome of a consumed approval | PASS |  |
| 125 | Consumed contexts do not count | PASS |  |
| 126 | Reader refusal | PASS |  |
| 127 | Same wording for unseen requests | PASS |  |
| 128 | Grant status in a repeat | PASS |  |
| 129 | Selection growth after consumption | PASS |  |
| 130 | Replay is marked | PASS |  |
| 131 | Unused approval is shown | PASS |  |
| 132 | Repeat without a read | PASS |  |
| 133 | Read is not skipped where it matters | PASS |  |
| 134 | Approval of a change, not of a state | PASS |  |
| 135 | Repeat while in progress | PASS |  |
| 136 | Approval within its context | PASS |  |
| 137 | Earlier request shown | PASS |  |
| 138 | Filter is a selector | PASS |  |
| 139 | Results carry no record content | PASS |  |
| 140 | Missing record under a record-scoped permission | PASS |  |
| 141 | Absent record and failed read | PASS |  |
| 142 | Other records close at consumption | PASS |  |
| 143 | Identifier that resolves to another record | PASS |  |
| 144 | Identifier format | PASS |  |
| 145 | Recorded outcome for every guarded operation | PASS |  |
| 146 | Redirected identifier on an operation that is not covered | PASS |  |
| 147 | Full read model at step 1 | PASS |  |
| 148 | Delete as declared by the operation | PASS |  |
| 149 | Non-string record identifiers refused | PASS |  |
| 150 | Query refused by S66 in the default mode | PASS |  |
| 151 | Null properties refused | PASS |  |
| 152 | Read with field-level denials | PASS |  |
| 153 | Read through a merged alias | PASS |  |
| 154 | Organization issuer key | PASS |  |
| 155 | Read with a withheld field does not leak | PASS |  |
| 156 | Stdio never prints the sign-in secret | PASS |  |
| 157 | Restart keeps the operator's denials | PASS |  |
| 158 | HTTP mapping requires its token | PASS |  |
| 159 | Copy through a merged source | PASS |  |
| 160 | Approval page of a copy | PASS |  |
| 161 | State hash covers the set leaves only | PASS |  |
| 162 | Request key after its context expired | PASS |  |
| 163 | Approval expires inside its context | PASS |  |
| 164 | Next record after a grant | PASS |  |
| 165 | Record scope for query and copy | PASS |  |
| 166 | Earlier write outcome on the page | PASS |  |
| 167 | Request key on early refusals | PASS |  |
| 168 | Record values that cannot be serialized | PASS |  |
| 169 | Page for a person not permitted | PASS |  |
| 170 | Read through an unreadable alias | PASS |  |
| 171 | Record write scope for approvers and grant makers | PASS |  |
| 172 | Field write denial of the principal at step 1 | PASS |  |
| 173 | Copy validation needs a reader | PASS |  |
| 174 | Unknown-link page for a person not permitted | PASS |  |
| 175 | Invalid input before any hash | PASS |  |
| 176 | One reader decision | PASS |  |
| 177 | Request key in every audit record | PASS |  |
| 178 | Sibling notice and page of a copy | PASS |  |
| 179 | Query page marks unbound values | PASS |  |
| 180 | Late read does not replace a newer record | PASS |  |
| 181 | MCP never strips a member | PASS |  |
| 182 | Grant status does not reveal definitions | PASS |  |
| 183 | S66 before any record read | PASS |  |
| 184 | Recorded outcome before the record scope | PASS |  |
| 185 | Grant matching before the pending cap | PASS |  |
| 186 | Unknown outcome recorded at consumption | PASS |  |
| 187 | Page access from permissions only | PASS |  |
| 188 | Records close with their decision and context | PASS |  |
| 189 | Organization approvers are authorized | PASS |  |
| 190 | Defaults | PASS |  |
| 191 | Hard limits | PASS |  |
| 192 | Invariants at the limits | PASS |  |
| 193 | Scope | PASS |  |
| 194 | Tightening and loosening | PASS |  |
| 195 | Configuration change voids a match | PASS |  |
| 196 | Setting changes are audited | PASS |  |
| 197 | Deployment record and `config_hash` | PASS |  |
| 198 | Notification for a longer pending lifetime | PASS |  |
| 199 | Poll and expiry members | PASS |  |
| 200 | Recorded conflict or failure is replayed (default mode) | PASS |  |
| 201 | Partial outcome for a partly succeeded request | PASS |  |
| 202 | Consumed record retained for the floor | PASS |  |
| 203 | Grant closes its record in the default mode | PASS |  |
| 204 | Read tool answers a denied record as absent | PASS |  |
| 205 | Approver model | PASS |  |
| 206 | Settings registry rules | PASS |  |
| 207 | Binding and the deployment record | PASS |  |
| 208 | Denial and cancellation lock at most one hour | PASS |  |
| 209 | Approver-rule change voids a match | PASS |  |
| 210 | Tightening the pending lifetime reaches a covered context | PASS |  |
| 211 | Registry completeness and bounded values | PASS |  |
| 212 | config_hash covers every setting in force | PASS |  |
| 213 | The read tool answers a denied record as absent only | PASS |  |
| 214 | The named approver model narrows S22 | PASS |  |
| 215 | The applied-to identifier is returned only where S77 permits | PASS |  |
| 216 | A recorded refusal carries a message in recorded_outcome | PASS |  |
| 217 | A short configured state key is refused at start | PASS |  |
| 218 | A start value that disagrees with the store is refused; preconditions cannot be changed live | PASS |  |
| 219 | An MCP schema fault reaches the core as invalid_input | PASS |  |
| 220 | Asked again while pending | PASS |  |
| 221 | The bound | PASS |  |
| 222 | The count survives a replaced record and a displayed page | PASS |  |
| 223 | accept carries no authority and is verified like any other request | PASS |  |
| 224 | The link | PASS |  |
| 225 | client_action | PASS |  |
| 226 | A connection veto is not a person act | PASS |  |
| 227 | A client cancel is not a decision | PASS |  |
| 228 | Distinguishing argument on an operation that is not covered | PASS |  |
| 229 | Unknown outcome is not decided by record state | PASS |  |
| 230 | An unknown outcome is kept and shown, on an operation that is not covered | PASS |  |
| 231 | Consumption rechecks covered superseded | PASS |  |
| 232 | Consumption rechecks covered binding | PASS |  |
| 233 | Consumption rechecks covered tightened | PASS |  |
| 234 | Consumption rechecks uncovered invalid approvals | PASS |  |
| 235 | Connection answers ignore page views after expired | PASS |  |
| 236 | Connection answers ignore page views after tightened | PASS |  |
| 237 | CAN-C person reader | PASS |  |
| 238 | CAN-C grant reader | PASS |  |
| 239 | CAN-C person non-reader | PASS |  |
| 240 | CAN-C grant non-reader | PASS |  |
| 241 | DEN-C person reader | PASS |  |
| 242 | DEN-C grant reader | PASS |  |
| 243 | DEN-C person non-reader | PASS |  |
| 244 | DEN-C grant non-reader | PASS |  |
| 245 | Schema refusal precedes responses on covered operations | PASS |  |
| 246 | Schema refusal precedes responses on uncovered operations | PASS |  |
| 247 | Sibling notices report cancellation cause and time | PASS |  |
| 248 | Consumption does not run a change twice through a grant | PASS |  |
| 249 | Cap counts both covered contexts and uncovered records | PASS |  |
| 250 | Ended uncovered lock at the cap leaves the store unchanged | PASS |  |
| 251 | Future-issued covered approval follows all three response rows | PASS |  |
| 252 | Uncovered approval outliving its pending lifetime still declines | PASS |  |
| 253 | Covered receipt refusals retain their precedence and shape | PASS |  |
| 254 | Consumption rechecks an expired covered context | PASS |  |
| 255 | Repeated consumption recheck failure is unavailable | PASS |  |
| 256 | Decline cancels only the current record after a stale replacement | PASS |  |
| 257 | Interleaved unknown consumption replays without an extra execution | PASS |  |
| 258 | Covered lock answers omit hash and skip record reads | PASS |  |
| 259 | Decline lock rolls back the grant charge | PASS |  |
| 260 | The consumed answer comes before a failed record read | PASS |  |
| 261 | Consumption recheck isolates the approval record status | PASS |  |
| 262 | Consumption recheck isolates context expiry inside receipt skew | PASS |  |
| 263 | Uncovered cap includes a covered approved context | PASS |  |
| 264 | Reopened covered denial remains one cap unit | PASS |  |
| 265 | Consumed covered context frees its cap unit | PASS |  |
| 266 | Signed receipt consumption rechecks approval authority | PASS |  |
| 267 | Expired tightened uncovered approval cannot be revived | PASS |  |
| 268 | Uncovered grant lock refusal audits omit rolled-back claims | PASS |  |
| 269 | S85-invalid covered approval is superseded on page display | PASS |  |
| 270 | Grant match on consumption repeat replays interleaved outcome | PASS |  |
| 271 | Decline never carries grant status for revoked grants | PASS |  |
| 272 | Uncovered decline lock rolls back the grant charge | PASS |  |
| 273 | Non-state refusals precede record-scoped permission checks | PASS |  |
| 274 | Stale person approval does not exclude the live grant | PASS |  |
| 275 | The refusal after a lapsed approval has a message | PASS |  |
| 276 | Ended covered denial reopens at cap in the same context | PASS |  |
| 277 | A cancellation raised at consumption does not name the approver in its audit | PASS |  |
| 278 | A not-covered approval voided by a setting change is closed with that reason | PASS |  |
| 279 | The repeat bound sends nothing for an unknown outcome | PASS |  |
| 280 | Server-issued consumption rechecks the account approver types | PASS |  |
| 281 | Tightening the pending lifetime does not shorten a decline lock below the approval's expiry | PASS |  |
| 282 | A request in flight completes under the settings it was verified with | PASS |  |
| 283 | A covered operation whose account allows no server-issued approver type refuses every request | PASS |  |
| 284 | A stored approval of a type the account no longer allows is no approval | PASS |  |
| 285 | A grant does not match where grant is not an allowed type; a cancel does not report a standing approval of a disallowed type | PASS |  |
| 286 | Tightening the pending lifetime does not break the page of a live approval | PASS |  |
| 287 | A check before the write that fails | PASS |  |
| 288 | The bound of the check | PASS |  |
| 289 | Outcomes where a check stops an entry | PASS |  |
| 290 | No conditional write, no write by default | PASS |  |
| 291 | A change after consumption is found | PASS |  |
| 292 | Two approved changes to one record | PASS |  |
| 293 | One record named twice | PASS |  |
| 294 | Disabling the mode closes approvals | PASS |  |
| 295 | The page says what the check does not find | PASS |  |
| 298 | Distinguishing argument on a create | PASS |  |
| 299 | A new value does not pass a denial or an unknown outcome under a grant | PASS |  |
| 300 | Two identical requests under a grant, not covered | PASS |  |
| 330 | A lapsed approval does not block a new request | PASS |  |
| 331 | A `decline` around a lapsed approval | PASS |  |
| 336 | A tightened pending lifetime and a `decline`, covered | PASS |  |
| 337 | A tightened pending lifetime ends an approved record's window at the approval's expiry | PASS |  |
| 310 | The consumption record names the settings the request was verified under | PASS |  |
| 312 | Grant state is not a setting | PASS |  |
| 332 | No server-issued approver type: queries, settings and decided contexts | PASS |  |
| 333 | A disallowed approval closed because the change ran | PASS |  |
| 334 | The page shows every argument, and different values look different | PASS |  |
| 335 | `approver_types` is that of the operation | PASS |  |

SUMMARY: PASS=305 FAIL=0 NOT AUTOMATED=3 NOT IMPLEMENTED=0
