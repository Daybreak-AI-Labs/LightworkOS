(() => {
  'use strict';
  const list=document.getElementById('account-inventory-list'), status=document.getElementById('account-inventory-status');
  if (!list) return;
  let serial=0, context=null, lost=false;
  const STATES={disabled:'are turned off','administrator-only':'are shown only to administrators',unavailable:'could not be read right now'};
  const node=(tag,text)=>{ const item=document.createElement(tag); item.textContent=text; return item; };
  function accountLabel(account) {
    if(account.expired) return ['Expired','warn'];
    if(account.renewal_state==='reauth_required') return ['Sign-in required','warn'];
    if(account.renewal_state==='ready') return ['Renewal ready','ok'];
    if(account.renewal_state && account.renewal_state!=='not configured') return ['Renewal: '+account.renewal_state.replace(/_/g,' '),'idle'];
    return null;
  }
  function accountRow(account) {
    const item=node('li',''); item.className='account-row';
    const heading=node('div',''); heading.className='account-row__heading';
    heading.append(node('strong',account.name));
    const status=accountLabel(account);
    if(status) { const badge=node('span',status[0]); badge.className='badge '+status[1]; heading.append(badge); }
    item.append(heading);
    const identity=node('p',account.identity); identity.className='muted';
    const sharing=node('p',account.owner+' · '+account.sharing); sharing.className='muted';
    item.append(identity, sharing);
    if(account.expires_at) {
      const date=window.mvTimeAbsolute ? window.mvTimeAbsolute(account.expires_at) : new Date(account.expires_at*1000).toLocaleString();
      item.append(node('p',(account.expired?'Expired at ':'Expires at ')+date+(account.renews?' · renewal configured':'')));
    }
    if(account.recovery_action) item.append(node('p',account.recovery_action));
    const menu=node('details','');
    const summary=node('summary','Details and account actions');
    summary.setAttribute('aria-label','Details and account actions for '+account.name);
    menu.append(summary,node('p',account.domain));
    if(account.workspace&&account.workspace.name) menu.append(node('p','Workspace: '+account.workspace.name));
    if(account.site_url) menu.append(node('p','Connected site: '+account.site_url));
    if(account.granted_scopes&&account.granted_scopes.length){
      const details=node('details','');
      details.append(node('summary','Provider access details'),node('p',account.granted_scopes.join(', ')));
      menu.append(details);
    }
    if(account.usage_coverage) menu.append(node('p',account.usage_coverage));
    const actions=node('div',''); actions.className='account-row__actions';
    const dependencies=node('a','Review used-by information'); dependencies.href=account.used_by_href||'/connections';
    const repair=node('a','Review or repair this account'); repair.href=account.credential_kind==='automation'?'/automations#oauth-connect':'/connections#cx-saved';
    actions.append(dependencies,repair); menu.append(actions); item.append(menu);
    return item;
  }
  const clear=()=>{serial++;lost=true;list.replaceChildren();document.getElementById('account-qualification-list')?.replaceChildren();status.textContent='Account access changed. Reload after selecting your workspace.';};
  document.addEventListener('lightwork:connection-access-lost',clear);
  document.addEventListener('lightwork:workspace-changed',clear);
  async function refresh() {
    if(lost)return;
    const attempt=++serial, controller=new AbortController(), timer=setTimeout(()=>controller.abort(),15000);
    status.textContent='Checking account inventory.';
    try {
      const response=await fetch('/api/v1/connections/inventory',{cache:'no-store',signal:controller.signal});
      if(attempt!==serial)return;
      if([401,403].includes(response.status)){clear();return;}
      if(!response.ok)throw new Error();
      const data=await response.json();
      if(attempt!==serial)return;
      if(!Array.isArray(data.accounts)||!Array.isArray(data.coverage)||typeof data.context!=='string')throw new Error();
      if(context&&context!==data.context){clear();return;} context=data.context;
      list.replaceChildren();
      data.accounts.forEach(account=>list.append(accountRow(account)));
      // A source that is off or limited to administrators is not missing data.
      const gaps=data.coverage.filter(item=>item.state!=='available');
      const unread=gaps.some(item=>item.state==='unavailable');
      const notes=gaps.map(item=>item.domain+' '+(STATES[item.state]||'could not be checked')+'.');
      status.textContent=[data.accounts.length ? data.accounts.length+' accounts listed.' : unread ? 'Some accounts could not be listed.' : 'No accounts are connected.'].concat(notes).join(' ');
    }catch(_){if(attempt===serial){list.replaceChildren();status.textContent='Account inventory is unavailable. Refresh before setting up a replacement account.';}}
    finally{clearTimeout(timer);}
  }
  const qualification=document.getElementById('account-qualification');
  if(qualification)qualification.addEventListener('toggle',async()=>{
    if(!qualification.open||lost)return;
    const output=document.getElementById('account-qualification-list'),notice=document.getElementById('account-qualification-status');
    const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),15000),attempt=serial;
    notice.textContent='Loading qualification evidence.';output.replaceChildren();
    try{
      const response=await fetch('/api/v1/connections/qualification',{cache:'no-store',signal:controller.signal});
      if(!response.ok)throw new Error();const data=await response.json();
      if(lost||attempt!==serial)return;if(context&&context!==data.context){clear();return;}
      notice.textContent=data.note;
      for(const row of data.rows){const item=node('li',row.label+' — '+row.surface+' — '+row.qualification+'. Synthetic: '+row.synthetic+'. Native: '+row.native+'. Live provider: '+row.live_provider+'. '+row.recovery);output.append(item);}
    }catch(_){notice.textContent='Qualification evidence is unavailable; support must not be assumed.';}
    finally{clearTimeout(timer);}
  });
  document.getElementById('account-inventory-refresh').addEventListener('click',refresh);
  document.addEventListener('lightwork:connection-saved',refresh);refresh();
})();
