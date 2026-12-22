// SPDX-License-Identifier: MIT
// A rejected edit must never hitch a ride on the next successful PUT.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const events = {};
const el = {addEventListener() {}};
const writes = [];
const context = vm.createContext({
  document: {
    querySelector: () => el,
    addEventListener(type, cb) { (events[type] ||= []).push(cb); },
  },
  window: el, setInterval() {}, clearTimeout() {}, setTimeout() {}, confirm: () => true,
  ResizeObserver: class {},
  AbortController,
  FormData: class { constructor(f) { return Object.entries(f.values || {}); } },
  fetch: async (url, opts) => {
    assert.equal(url, '/api/config');
    writes.push(JSON.parse(opts.body));
    return {ok: false, json: async () => ({error:'rejected'})};
  },
});
for (const name of ['app','observe','journal','diagnostics','dashboard']) {
  const src = fs.readFileSync(__dirname + '/../manager/web/' + name + '.js', 'utf8');
  vm.runInContext(src.replace(/^load\(\);$/m, ''), context);
}
const original = {groups:[{id:'one'}],rule_groups:{'example.org':'one'},sources:[{id:'one'}],
  manual:{'example.org':['1.1.1.1']},selected:{},pinned:{},exclusions:[],disabled:[]};
async function test() {
  const cacheCard=vm.runInContext("status={}; statCards({total:100,paths:{cache:48},ready_cache:19,shared_replies:35,cache_entries:214})",context);
  assert.deepEqual([...cacheCard.matchAll(/class="label">([^<]+)<\/div>/g)].map(match=>match[1]),
    ['В текущую минуту','Всего запросов','Ошибки DNS','Средний ответ','Ответов из кэша','Локальные правила']);
  assert.match(cacheCard,/Ответов из кэша<\/div><div class="value">48%/);
  assert.match(cacheCard,/48 \(19 сразу\) · 35 общих всего · 214 записей/);
  assert.match(vm.runInContext("statCards({total:0,paths:{cache:0},ready_cache:0})",context),/Ответов из кэша<\/div><div class="value">—/);
  const timing=vm.runInContext("aiJournalNote({queue_ms:7,deferred_ms:50,attempts:[{server:'tls://resolver.test',reused:true,exchange_ms:38,connect_ms:0,socket_wait_ms:0}]})",context);
  for (const part of ['Очередь','Ожидание повтора','resolver.test','повторное соединение','38']) assert.ok(timing.includes(part),part);
  const history=vm.runInContext("diagnosticStatistics({total:1,retained:0,network_incidents:1,network_history:[{at:'2026-12-15T20:25:00Z',hosts:['resolver.test'],reason:'mixed_timeout',skipped:5,stale:3,duration_ms:400,active_probes:2,oldest_probe_ms:375}]})",context);
  for (const part of ['История сбоев DNS','UDP и TCP','resolver.test','400','Фоновых проверок при последнем тайм-ауте — 2','375']) assert.ok(history.includes(part),part);
  vm.runInContext('cfg = ' + JSON.stringify(original), context);
  for (const [key, value] of [['action','delete-source:one'],['action','delete-record:example.org'],
    ['action','exclude:example.org'],['observe','delete-group']]) {
    const b = {dataset:{[key]:value,id:'one'},classList:{contains:()=>false}};
    const target = {closest:s=>s==='[data-'+key+']'?b:null};
    for (const fn of events.click) await fn({target});
    assert.notDeepEqual(writes.pop() || original, original, value);
    assert.deepEqual(JSON.parse(vm.runInContext('JSON.stringify(cfg)',context)), original, value);
  }
  for (const id of ['provider-form','pin-form','update-form','source-priority-form','settings-form','diagnostic-settings-form','restore-form']) {
    const target = {getAttribute:()=>id, dataset:{domain:'example.org'},values:{ip:'1.2.3.4',provider:'one',primary:'one'},
      elements:{file:{files:[{size:12,text:async ()=>'{"schema":1}'}]}}};
    await events.submit[0]({target,preventDefault() {}});
    assert.notDeepEqual(writes.pop() || original, original, id);
    assert.deepEqual(JSON.parse(vm.runInContext('JSON.stringify(cfg)',context)), original, id);
  }
  vm.runInContext(fs.readFileSync(__dirname + '/../manager/web/update.js','utf8'),context);
  assert.match(context.managerUpdatePanel(), /value="04:00" disabled/);
  assert.match(context.managerUpdatePanel({enabled:true,minute:1439}), /value="23:59"/);
  for (const enabled of [true,false]) {
    const target = {id:'manager-schedule',values:enabled?{enabled:'on'}:{},elements:{time:{value:'00:05'}}};
    context.fetch=async (url,options)=>{
      assert.equal(url,'/api/update-schedule');
      assert.deepEqual(JSON.parse(options.body),{enabled,minute:5});
      return {ok:true,json:async()=>JSON.parse(options.body)};
    };
    await events.submit[0]({target,preventDefault() {}});
    assert.equal(vm.runInContext('cfg.manager_update.enabled',context),enabled);
  }
  // Rotation can remove all matches from the page being viewed.
  const offsets = [];
  let filtered;
  context.fetch = async url => {
    const offset = Number(new URL(url,'http://localhost').searchParams.get('offset'));
    offsets.push(offset);
    return {ok:true,json:async()=>({filtered,rows:offset<filtered?[{}]:[]})};
  };
  vm.runInContext("page='logs'; updateJournal=data=>{globalThis.shown=data.rows.length}",context);
  for (const count of [151,150,3,0]) {
    filtered=count;
    offsets.length=0;
    await vm.runInContext("logOffset=150; journalPage('refresh')",context);
    assert.deepEqual(offsets,count>0 && count<=150?[150,0]:[150]);
    assert.equal(vm.runInContext('logOffset',context),count>150?150:0);
    assert.equal(context.shown,count?1:0);
  }
  context.document.documentElement={hasAttribute:()=>false};
  context.document.createElement=()=>({
    insertAdjacentHTML(_,html){this.html=html;},append(node){this.details=node.textContent;},querySelector(){return {};},
  });
  context.managerUpdatePanel=context.managerRemovalPanel=context.refreshManagerUpdater=()=>'';
  vm.runInContext("page='settings'; status={platform:'OpenWrt'}; cfg={}",context);
  for (const state of ['absent','stopped','ready','active']) {
    let section;
    el.prepend=node=>{section=node;};
    context.fetch=async url=>{
      assert.ok(['/api/backups','/api/dns-priority'].includes(url));
      return {ok:true,json:async()=>url==='/api/backups'?[]:{isolation_state:state,isolation_enabled:state==='active',isolation_ipv4:state,isolation_ipv6:state,isolation_mark_ipv4:'0x01000000',isolation_mark_ipv6:'0x02000000'}};
    };
    await vm.runInContext('settings()',context);
    if (state==='absent') assert.match(section.html,/name="dns_priority"/);
    else {
      assert.match(section.html,/name="dns_isolation"/);
      assert.equal(section.html.includes('checked'),state==='active');
      if(state==='active') assert.match(section.details,/IPv4.*0x01000000.*IPv6.*0x02000000/);
    }
  }
  for (const code of ['already_stored','no_memory','ineligible']) {
    assert.ok(vm.runInContext('aiJournalNote({ptr_cache:"'+code+'"})',context),code);
  }
}
test().catch(err=>{console.error(err);process.exitCode=1;});
