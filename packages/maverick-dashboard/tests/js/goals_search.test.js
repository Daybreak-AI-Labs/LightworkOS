const {test}=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {JSDOM}=require('jsdom');
const template=fs.readFileSync(path.join(__dirname,'../../maverick_dashboard/templates/goals.html'),'utf8').replace(/<script nonce="\{\{ csp_script_nonce \}\}">/g, "<script>");
const source=template.match(/<script>([\s\S]*?)<\/script>/)[1];
const settle=()=>new Promise(resolve=>setTimeout(resolve,240));
// Search reads one bounded page of the retained task list at a time
// (/api/v1/goals/search-page), bound to the page's account context.
function fixture(t,{url='https://lightwork.test/goals',filters=''}={}){const dom=new JSDOM(filters+'<input id="run-search-q" data-context="ctx-1"><div id="run-list"><p>Original permitted task</p></div><p id="run-search-status" role="status"></p><button id="run-search-retry" hidden>Retry</button><button id="run-search-older" hidden>Search older work</button><button id="run-more" data-next-offset="" hidden>Show more tasks</button>',{url,runScripts:'outside-only'});t.after(()=>dom.window.close());const w=dom.window,calls=[];w.TextDecoder=TextDecoder;
  w.fetch=(url,options)=>new Promise(resolve=>calls.push({url,options,resolve}));w.eval(source);const el=id=>w.document.getElementById('run-search-'+id);
  return{w,calls,el,list:w.document.getElementById('run-list'),type:value=>{el('q').value=value;el('q').dispatchEvent(new w.Event('input'));}};}
const reply=rows=>new Response(JSON.stringify({context:'ctx-1',items:rows,complete:true,continuation:''}),{status:200,headers:{'Content-Type':'application/json'}});
test('clearing a pending search invalidates its late result even if cancellation arrives too late',async t=>{const h=fixture(t);h.type('old');await settle();h.type('');h.calls[0].resolve(reply([{id:2,title:'Obsolete',status:'done'}]));await settle();assert.match(h.list.textContent,/Original permitted/);assert.doesNotMatch(h.list.textContent,/Obsolete/);assert.equal(h.el('status').textContent,'');});
test('the newest query owns results and searched task titles open the normal task view',async t=>{const h=fixture(t);h.type('first');await settle();h.type('second');await settle();h.calls[1].resolve(reply([{id:3,title:'Latest <img>',status:'blocked_budget'}]));await settle();h.calls[0].resolve(reply([{id:2,title:'Obsolete',status:'done'}]));await settle();assert.match(h.list.textContent,/Latest <img>/);assert.equal(h.list.querySelector('img'),null);assert.equal(h.list.querySelector('.g-row__title a').getAttribute('href'),'/chat/goal/3');assert.match(h.list.textContent,/blocked budget/);assert.match(h.calls[1].url,/^\/api\/v1\/goals\/search-page\?q=second&/);assert.equal(h.calls[1].options.headers['X-Lightwork-Task-Search-Context'],'ctx-1');});
test('service failure preserves query and previous results, with an explicit successful retry',async t=>{const h=fixture(t);h.type('customer');await settle();h.calls[0].resolve({ok:false,status:503});await settle();assert.equal(h.el('q').value,'customer');assert.match(h.list.textContent,/Original permitted/);assert.match(h.el('status').textContent,/could not be read\. Previous results and your words are kept/);assert.equal(h.el('retry').hidden,false);h.el('retry').click();await settle();h.calls[1].resolve(reply([]));await settle();assert.match(h.list.textContent,/No matching tasks/);assert.match(h.el("status").textContent,/0 matching tasks found/);assert.equal(h.el('retry').hidden,true);});
for(const code of [401,403])test(`HTML ${code} removes private search content before parsing and locks retry`,async t=>{const h=fixture(t);let parsed=false;h.type('private');await settle();h.calls[0].resolve({ok:false,status:code,json:async()=>{parsed=true;throw new Error('html');}});await settle();assert.equal(parsed,false);assert.equal(h.list.textContent,'');assert.equal(h.el('q').disabled,true);assert.equal(h.el('retry').hidden,true);assert.match(h.el('status').textContent,/sign.in or access changed/);h.type('');assert.equal(h.list.textContent,'');});
test('a task id from search results cannot add markup or break out of its links',async t=>{const h=fixture(t);h.type('odd');await settle();const odd='7" onmouseover="x';h.calls[0].resolve(reply([{id:odd,title:'Odd',status:'failed'}]));await settle();const row=h.list.querySelector('.g-row');assert.equal(row.id,odd);assert.equal(row.getAttribute('onmouseover'),null);const hrefs=[...h.list.querySelectorAll('a')].map(a=>a.getAttribute('href'));assert.deepEqual(hrefs,['/chat/goal/'+encodeURIComponent(odd),'/goals/'+encodeURIComponent(odd)+'/trajectory','/goals/'+encodeURIComponent(odd)+'/plan','/goals/'+encodeURIComponent(odd)+'/errors']);assert.equal(h.list.querySelectorAll('[onmouseover]').length,0);});
test('search results show how risky a task\'s wording looks, in plain words',async t=>{const h=fixture(t);h.type('pay');await settle();h.calls[0].resolve(reply([{id:4,title:'Pay the vendors',status:'done',risk_tier:'medium',risk_reasons:'moves money'},{id:5,title:'Notes',status:'done',risk_tier:null}]));await settle();const rows=h.list.querySelectorAll('.g-row');assert.match(rows[0].textContent,/Looks medium risk \(its wording mentions: moves money\)/);assert.doesNotMatch(rows[1].textContent,/Looks/);});

test('a Tasks handoff keeps its search, status, and older-work cursor', async t => {
  const initial = '?q=Find%20report%20%26%20invoice&status=running&search_after=protected-position';
  const ui = fixture(t, {
    url: 'https://lightwork.test/goals' + initial,
    filters: '<button data-g-filter="running active in_progress pending">In progress</button>',
  });
  await settle();
  assert.equal(ui.el('q').value, 'Find report & invoice');
  assert.equal(ui.w.location.search, initial);
  const params = new URL(ui.calls[0].url, ui.w.location.origin).searchParams;
  assert.equal(params.get('q'), 'Find report & invoice');
  assert.equal(params.get('cursor'), 'protected-position');
  ui.calls[0].resolve(reply([{id:1,title:'Working report',status:'running'},{id:2,title:'Finished report',status:'done'}]));
  await settle();
  assert.equal(ui.list.querySelector('[id="1"]').hidden, false);
  assert.equal(ui.list.querySelector('[id="2"]').hidden, true);
});
