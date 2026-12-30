import { mutated } from './core.mjs';

export const lockIsRunning=(owner,end,now)=>!!owner&&['denied','cancelled'].includes(owner.status)&&end>now;

export function approvedWindowEnd(record,context,tightenedPendingEnd) {
  // A cancelled approval contributes to lifetime tightening, but cannot be declined again.
  const statuses=tightenedPendingEnd===undefined?['approved','expired']:['approved','expired','cancelled'];
  if(!statuses.includes(record?.status))return 0;
  const claims=JSON.parse(record.claims??'{}');
  if(claims.approver?.type!=='person')return 0;
  return context?.expires??Math.max(tightenedPendingEnd??record.expires,claims.exp);
}

export function responseDecision({usableUntil=0,action,covered,context,record,now,locked=false,retry=0,standing=false,prepared,cancelVoids=false,replaceAction=false,showApproval=false,followDisplay=false,omitLockedAction=false}) {
  const owner=context??record,storedAction=owner?.client_action;
  const refuse=(code,extra={})=>({code,...extra});
  const cancelled=(client,stands=false,after=0,effect)=>refuse('approval_cancelled',{client,stands,retry:after,effect});
  if(locked&&owner?.status==='denied')return refuse('approval_denied',{retry});
  if(locked&&owner?.status==='cancelled') {
    const client=omitLockedAction?undefined:replaceAction&&action?action:storedAction;
    return cancelled(client,false,retry,replaceAction&&action?{replaceAction:action}:undefined);
  }
  const dismiss=action==='cancel'&&!cancelVoids;
  if(dismiss) {
    if(covered&&context?.status==='open') {
      if(showApproval&&record?.status==='approved')return cancelled(action,true);
      if(followDisplay)return cancelled(action,false);
      return refuse('approval_required',{prepared});
    }
    if(!covered&&record?.status==='pending'&&record.expires>now)return refuse('approval_required');
    return cancelled(action,!covered&&standing,0);
  }
  if(action==='decline'||cancelVoids) {
    if(covered&&context?.status!=='open')return cancelled(action);
    let end=record?.status==='pending' ? context?.expires??record.expires : approvedWindowEnd(record,context);
    // Past that window the approval can still be used until `usableUntil`, within the skew.
    if(end<=now&&action==='decline')end=usableUntil;
    if(action==='decline'&&record) {
      // Off: let the displayed or housekeeping status decide whether an approval can be declined.
      if(mutated('decline-follows-record-status')&&!['pending','approved'].includes(record.status))end=0;
      // Off: cut off a decline at the uncovered record's pending lifetime.
      if(!covered&&mutated('decline-stops-at-pending-expiry'))end=Math.min(end,record.expires);
    }
    if(end>now)return cancelled(action,false,undefined,{cancelUntil:end});
    return cancelled(action,false,0);
  }
  return undefined;
}
