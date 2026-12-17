'use strict';
const namedProfiles=()=>cfg.dns_profiles||[];
const namedProfile=id=>namedProfiles().find(p=>p.id===id);
const profileUsers=id=>(cfg.groups||[]).filter(g=>g.dns_profile_id===id);
const profileTitle=g=>'Профиль · '+(namedProfile(g.dns_profile_id)?.name||'не найден');
function profileTabs(){
 const tabs=[['profiles','Профили'],['dns','Состояние серверов'],['dns-catalog','Каталог Smart DNS']];
 return `<div class="profile-bar"><div class="profile-tabs">${tabs.map(([key,label])=>
  `<a href="#${key}" ${page===key?'aria-current="page"':''}>${label}</a>`).join('')}</div>
  ${ob('＋ Создать профиль','profile-new','','primary')}</div>`;
}
function mainProfile(p){
 if(p.mode!=='gateway')return p;
 return {mode:p.mode,server_selection:p.gateway_selection,
  upstreams:p.gateway_endpoints?.length?p.gateway_endpoints:(p.endpoint?[p.endpoint]:[]),
  fallbacks:p.allow_fallback?[...p.upstreams,...p.fallbacks]:[]};
}
function profileCard(p,main=false){
 const gateway=p.mode==='gateway',attr=main?'':'data-id="'+esc(p.id)+'"';
 const users=main?[]:profileUsers(p.id);
 const statusLink='#dns?profile='+encodeURIComponent(main?'main':'profile:'+p.id);
 const count=(n,label)=>`<a href="${statusLink}" title="Состояние серверов"><strong>${n}</strong> ${label}</a>`;
 return `<section class="panel named-profile${main?' main-profile':''}">
  <div class="panel-head"><h2 class="group-heading">${icon(main?'globe':'layers')}${main?'Основной DNS':esc(p.name)}</h2>
   ${main?'<span class="chip">По умолчанию</span>':''}</div>
  <div class="profile-counts">${count(p.upstreams.length,'Основные')}${count(p.fallbacks.length,'Резервные')}</div>
  <div class="profile-server"><b>${gateway?'Cloudflare Gateway':esc(p.upstreams[0]||'Нет серверов')}</b>
   <span class="muted">${p.server_selection==='fastest'?'Авто по задержке':'По порядку'}</span></div>
  <div class="profile-users">${main?'Для всех доменов без отдельного DNS':users.map(g=>ob(esc(g.name),'edit-group','data-id="'+esc(g.id)+'"','chip')).join('')||'Пока не назначен'}</div>
  <div class="actions">${main?btn('Изменить','edit-profile','small'):ob('Изменить','profile-edit',attr,'small')}
   ${gateway?'':ob('Копировать',main?'copy-main':'profile-copy',attr,'small')}
   ${main?'':ob('Удалить','profile-delete',attr+(users.length?' disabled title="Сначала переназначьте группы"':''),'small danger')}</div>
 </section>`;
}
function profileAssignments(){
 const rows=(cfg.groups||[]).map(g=>{
  const p=namedProfile(g.dns_profile_id);
  const hint=g.ai_dns?'Автоподбор для сервиса':p?p.upstreams[0]:g.dns||'Как для всей сети';
  return `<div class="profile-assignment">
   ${ob(groupMark(g.id)+esc(g.name)+(g.enabled?'':' · выкл.'),'edit-group','data-id="'+esc(g.id)+'"','group-heading')}
   ${groupDnsSelect(g)}<span class="muted">${esc(hint)}</span></div>`;
 }).join('');
 return `<section class="panel profile-assignments"><div class="panel-head"><h2>DNS для групп</h2>${applyButton()}</div>
 <p class="muted">Выберите источник, сохраните группу и примените изменения.</p>
 ${rows||'<a href="#groups">Создать группу правил</a>'}</section>`;
}
function renderProfiles(){
 $('#content').innerHTML=profileTabs()+'<div class="profile-grid">'+
  profileCard(mainProfile(dnsDraft),true)+namedProfiles().map(p=>profileCard(p)).join('')+'</div>'+profileAssignments();
}
async function profilesPage(){
 const p=await api('dns-profile');
 if(page!=='profiles')return;
 dnsDraft=p;
 renderProfiles();
}
function assignProfile(input){
 const g=cfg.groups.find(item=>item.id===input.dataset.group);
 const mode=input.value;
 input.value=groupDnsMode(g);
 groupForm(g.id);
 const form=$('#group-form');
 form.elements.dns_mode.value=mode;
 syncGroupDns(form);
 if(mode==='manual')form.elements.dns.focus();
}
function profileForm(id,copy=false,source){
 const p=source||namedProfile(id)||{name:'',server_selection:'ordered',upstreams:[],fallbacks:[]};
 const edit=id&&!copy,users=edit?profileUsers(id):[];
 modal(edit?'Изменить DNS-профиль':'Создать DNS-профиль',`<form id="named-profile-form" data-id="${edit?esc(id):''}">
  ${users.length?`<p class="note">После применения изменится DNS в группах «${users.map(g=>esc(g.name)).join('», «')}».</p>`:''}
  ${field('name','Название профиля',copy?p.name.slice(0,55)+' — копия':p.name,'text','required maxlength="64" placeholder="Например, Медиа"')}
  ${select('server_selection','Выбор сервера',selectionModes,p.server_selection)}
  <p class="muted">Укажите по одному адресу на строку. Поддерживаются https://, h3://, tls:// и quic://. Чтобы переместить адрес, выберите строку.</p>
  ${poolEditor('upstreams','Основные серверы',p.upstreams)}${poolEditor('fallbacks','Резервные серверы',p.fallbacks)}
  <p class="muted">Резерв необязателен. Если все серверы недоступны, группа не переключится на общий DNS.</p>
  <button class="primary">Сохранить профиль</button></form>`);
 $('#named-profile-form').elements.upstreams.required=true;
}
async function saveProfile(f,v){
 const profiles=namedProfiles(),id=f.dataset.id||'dns-'+Date.now().toString(36);
 const name=v.name.trim(),list=text=>text.split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
 if(name.toLowerCase()==='основной dns'&&namedProfile(id)?.name!==name)throw Error('Это название занято основным профилем');
 if(!name||profiles.some(p=>p.id!==id&&p.name.toLowerCase()===name.toLowerCase()))throw Error('Укажите уникальное название профиля');
 const p={id,name,server_selection:v.server_selection,upstreams:list(v.upstreams),fallbacks:list(v.fallbacks)};
 if(!p.upstreams.length)throw Error('Укажите хотя бы один основной сервер');
 const next=f.dataset.id?profiles.map(item=>item.id===id?p:item):[...profiles,p];
 f.inert=true;
 try{await save({...cfg,dns_profiles:next})}finally{f.inert=false}
 $('#modal').close();
 if(page!=='profiles'){location.hash='profiles';return}
 return render();
}
async function deleteProfile(id){
 const users=profileUsers(id);
 if(users.length)throw Error('Сначала измените DNS в группах «'+users.map(g=>g.name).join('», «')+'».');
 if(!confirm('Удалить профиль «'+namedProfile(id).name+'»?'))return;
 await save({...cfg,dns_profiles:namedProfiles().filter(p=>p.id!==id)});
 return render();
}
