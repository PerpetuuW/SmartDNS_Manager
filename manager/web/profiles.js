'use strict';
const namedProfiles=()=>cfg.dns_profiles||[];
const namedProfile=id=>namedProfiles().find(p=>p.id===id);
const profileUsers=id=>(cfg.groups||[]).filter(g=>g.dns_profile_id===id);
const profileTitle=g=>'Профиль · '+(namedProfile(g.dns_profile_id)?.name||'не найден');
function profilesPage(){
 const addresses=list=>list.length?list.map(u=>`<div class="mono">${esc(u)}</div>`).join(''):'<span class="muted">Не заданы</span>';
 const cards=namedProfiles().map(p=>{
  const users=profileUsers(p.id),attr='data-id="'+esc(p.id)+'"';
  return `<section class="panel named-profile">
   <div class="panel-head"><h2 class="group-heading">${serviceIcon('globe')}${esc(p.name)}</h2><span class="chip">${p.server_selection==='fastest'?'Авто по задержке':'По порядку'}</span></div>
   <dl><dt>Основные</dt><dd>${addresses(p.upstreams)}</dd><dt>Резервные</dt><dd>${addresses(p.fallbacks)}</dd></dl>
   <div class="profile-users"><span class="muted">Группы</span>${users.map(g=>`<a class="chip" href="#groups">${esc(g.name)}</a>`).join('')||'<span class="muted">Пока не назначен</span>'}</div>
   <div class="actions">${ob('Изменить','profile-edit',attr,'small')}${ob('Копировать','profile-copy',attr,'small')}${ob('Удалить','profile-delete',attr,'small danger')}</div>
  </section>`;
 }).join('');
 $('#content').innerHTML=`<section class="panel profile-toolbar"><div class="panel-head"><h2>Мои профили · ${namedProfiles().length}</h2><div class="actions">${ob('＋ Создать профиль','profile-new')}${applyButton()}</div></div>
 <p class="muted">Выберите профиль в разделе <a href="#groups">«Группы правил»</a>. Один профиль можно назначить нескольким группам. Изменения вступят в силу после применения.</p></section>
 <div class="profile-grid">${cards||'<p class="muted">Создайте первый профиль и добавьте в него DNS-серверы.</p>'}</div>`;
}
function profileForm(id,copy=false){
 const p=namedProfile(id)||{name:'',server_selection:'ordered',upstreams:[],fallbacks:[]};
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
 if(!name||profiles.some(p=>p.id!==id&&p.name.toLowerCase()===name.toLowerCase()))throw Error('Укажите уникальное название профиля');
 const p={id,name,server_selection:v.server_selection,upstreams:list(v.upstreams),fallbacks:list(v.fallbacks)};
 if(!p.upstreams.length)throw Error('Укажите хотя бы один основной сервер');
 const next=f.dataset.id?profiles.map(item=>item.id===id?p:item):[...profiles,p];
 f.inert=true;
 try{await save({...cfg,dns_profiles:next})}finally{f.inert=false}
 $('#modal').close();
 return render();
}
async function deleteProfile(id){
 const users=profileUsers(id);
 if(users.length)throw Error('Сначала измените DNS в группах «'+users.map(g=>g.name).join('», «')+'».');
 if(!confirm('Удалить профиль «'+namedProfile(id).name+'»?'))return;
 await save({...cfg,dns_profiles:namedProfiles().filter(p=>p.id!==id)});
 return render();
}
