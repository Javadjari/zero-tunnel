'use strict';
let xuiView=null;
function demoXui(){const out={tag:'poolbridge-demo',protocol:'socks',settings:{servers:[{address:'127.0.0.1',port:10801}]}};return {connected:true,url:'http://127.0.0.1:2053/private/',pinned:false,pending:false,records:[{id:'demo-route',key:'user:ali',email:'ali',inbound_id:1,inbound_tag:'inbound-443',mode:'user',listen:'127.0.0.1:10801',remote_id:'aaaaaaaaaaaa',exit_id:'one',outbound:out,rule:{type:'field',ruleTag:'demo-route',user:['ali'],outboundTag:'poolbridge-demo'}}],inbounds:[{id:1,remark:'ورودی اصلی',port:443,protocol:'vless',enable:true,tag:'inbound-443',clients:[{email:'ali',enable:true},{email:'sara',enable:true}]}],outbounds:[{tag:'direct',protocol:'freedom'}]};}
function xuiPage(){
  const saved=state.demo?demoXui():state.xui||{},view=xuiView||saved,records=saved.records||[];
  return head('کانفیگ، خروجی، قانون؛ یک‌جا.','اتصال به 3x-ui همین سرور ایران؛ بدون پایش یا سرویس دائمی جدید.',btn(saved.connected?'ویرایش اتصال API':'اتصال به 3x-ui','xui-connect','','primary'))+
    (saved.pending?'<div class="notice danger" role="alert">یک عملیات ناقص ثبت شده است. پیش از تغییر بعدی، تنظیمات را بازیابی کن. '+btn('بررسی و بازیابی','xui-recover')+'</div>':'')+
    `<section class="card xui-intro"><div><span class="eyebrow">3X-UI / ON DEMAND</span><h2>${saved.connected?'پنل متصل است':'ابتدا پنل محلی را معرفی کن'}</h2><p>${saved.connected?esc(saved.url):'URL کامل پنل و توکن API با دسترسی admin؛ API سازگار با 3x-ui 3.x لازم است.'}</p><small>ساخت کاربر داخل inbound آمادهٔ VLESS، VMess یا Trojan انجام می‌شود؛ تنظیمات TLS و Reality از همان inbound استفاده می‌شوند.</small></div><div class="xui-actions">${saved.connected?btn('دریافت ورودی‌ها و کاربران','xui-refresh','','primary')+btn('فراموش‌کردن اتصال','xui-disconnect'):''}</div></section>`+
    (saved.connected?`<div class="xui-tools">${btn('+ ساخت کانفیگ و اتصال خروجی','xui-create','','primary')}${btn('خروجی کاربر موجود','xui-user')}${btn('خروجی کل inbound','xui-inbound')}</div>`:'')+
    (view.inbounds?card('ورودی‌های 3x-ui',table(['نام','پروتکل','پورت','کاربران','وضعیت'],view.inbounds.map(r=>[esc(r.remark||r.tag),mono(r.protocol),mono(r.port),num(r.clients?.length),tag(r.enable?'فعال':'خاموش',r.enable?'':'warn')]))):saved.connected?empty('فهرست هنوز دریافت نشده','برای شروع، ورودی‌ها و کاربران را دریافت کن؛ دریافت خودکار دوره‌ای نداریم.'):'')+
    card('قانون‌های ساخته‌شده با Zero Tunnel',records.length?table(['هدف','نوع قانون','SOCKS محلی','outbound','وضعیت نگاشت','مدیریت'],records.map(r=>{const exists=state.config.mappings.some(m=>m.listen===r.listen&&m.remote_id===r.remote_id&&m.exit_id===r.exit_id);return [esc(r.email||r.inbound_tag),tag(r.mode==='user'?'کاربر در همهٔ inboundها':'کل inbound','neutral'),mono(r.listen),mono(r.outbound.tag),tag(exists?'موجود':'نیازمند تنظیم خروجی',exists?'':'warn'),btn('تغییر خروجی','xui-edit',`data-id="${esc(r.id)}"`)+btn('حذف قانون','xui-remove',`data-id="${esc(r.id)}"`)];})):empty('هنوز قانونی ساخته نشده','ساخت کانفیگ جدید یا انتخاب کاربر موجود، outbound و قانون مرتبط را هم ثبت می‌کند.'))+
    '<div class="telemetry-note">قانون کاربر با email در تمام inboundهای آن هویت اعمال می‌شود. قانون‌های کاربر مقدم بر قانون کل inbound هستند؛ قانون‌های اختصاصی Zero Tunnel پس از قانون داخلی API و پیش از سایر قانون‌های موجود قرار می‌گیرند. تغییر مسیریابی ممکن است Xray را کوتاه راه‌اندازی دوباره کند. با تغییر یا حذف پورت SOCKS، خروجی مرتبط را دوباره تنظیم کن.</div>';
}
function xuiNumber(name,title,value){return `<label>${title}<input name="${name}" type="number" min="0" max="${name==='days'?36500:1000000}" step="any" value="${esc(value)}" required></label>`;}
async function xuiLoad(){
  if(state.demo){xuiView=demoXui();return;}
  const result=await perform('xui_inventory');xuiView=result;$('#modal').close();
}
async function xuiForm(mode,record=null){
  if(!xuiView?.inbounds){await xuiLoad();}
  const rows=xuiView.inbounds.filter(r=>r.enable&&!r.nodeId&&(['vless','vmess','trojan'].includes(r.protocol)||(mode==='inbound'&&r.protocol==='wireguard')));
  if(!rows.length)throw Error('یک inbound محلی و فعال آماده کن؛ قانون کل inbound برای WireGuard هم قابل انتخاب است.');
  if(!state.config.mappings.length)throw Error('ابتدا یک پورت SOCKS در Zero Tunnel بساز.');
  const inbound=rows.find(r=>String(r.id)===String(record?.inbound_id))||rows[0];
  const title=mode==='create'?'ساخت کانفیگ و تعیین خروجی':mode==='inbound'?'تعیین خروجی کل inbound':'تعیین خروجی کاربر موجود';
  modal(title,`<p>outbound به SOCKS محلی وصل می‌شود؛ قانون قبلی همین هدف در Zero Tunnel به‌روز می‌شود.</p><div class="form-grid">${select('inbound_id','ورودی 3x-ui',rows.map(r=>[r.id,(r.remark||r.tag)+' · '+r.protocol+' / '+r.port]),inbound.id)}${mode==='create'?field('email','نام / email یکتای کاربر','','text','فقط حروف لاتین، عدد و _@.+-'):mode==='user'?'<div id="xui-client-field"></div>':''}${select('listen','خروجی SOCKS',state.config.mappings.map(m=>{const r=state.config.remotes.find(r=>r.id===m.remote_id);return [m.listen,m.name+' · '+proto(r?.transport)+' · '+m.listen];}),record?.listen||state.config.mappings[0].listen)}${mode==='create'?xuiNumber('quota_gb','حجم (GiB) · صفر نامحدود',0)+xuiNumber('days','اعتبار از اکنون (روز) · صفر نامحدود',0)+select('flow','VLESS flow',[['','بدون flow'],['xtls-rprx-vision','Vision · فقط TCP/RAW با TLS یا Reality']],''):''}</div><p class="notice">${mode==='inbound'?'همهٔ کاربران این inbound به خروجی انتخابی می‌روند؛ قانون‌های اختصاصی کاربر اولویت دارند.':'قانون email روی این هویت در همهٔ inboundهایش اعمال می‌شود.'}</p>`,'xui_apply',{mode,...(record?{inbound_id:record.inbound_id,email:record.email}:{})});
  if(mode==='create'){const email=$('#action-form [name=email]');email.maxLength=80;email.pattern='[A-Za-z0-9_@.+\\-]{1,80}';}if(mode==='user')xuiClients(inbound.id,record?.email);
  if(record){$('#action-form [name=inbound_id]').disabled=true;if(mode==='user')$('#action-form [name=email]').disabled=true;}
  $('#submit-action').textContent=mode==='create'?'ساخت کانفیگ و ثبت قانون':'ثبت خروجی و قانون';
}
function xuiClients(id,email=''){
  const inbound=xuiView?.inbounds.find(r=>String(r.id)===String(id));
  if($('#xui-client-field'))$('#xui-client-field').innerHTML=select('email','کاربر', (inbound?.clients||[]).filter(c=>c.email).map(c=>[c.email,c.email]),email);
}
async function xuiAction(a,el){
  if(a==='xui-connect'){modal('اتصال به API پنل 3x-ui',`<p>پنل باید روی همین سرور ایران باشد. توکن فقط در فایل root-only ذخیره می‌شود؛ در وضعیت عمومی یا پشتیبان تنظیمات تونل قرار نمی‌گیرد.</p>${field('url','URL کامل پنل 3x-ui',state.xui?.url||'http://127.0.0.1:2053/','url','مسیر اختصاصی ورود را هم وارد کن؛ HTTP فقط روی IP لوپ‌بک مجاز است.')}${field('public_host','IP یا دامنهٔ عمومی کانفیگ','','text','آدرسی که کاربران VPN به آن وصل می‌شوند؛ بدون پروتکل و پورت.')}${field('token','توکن admin پنل 3x-ui','','password')}${field('pin','SHA256 گواهی HTTPS (اختیاری)','','text','برای گواهی خودامضا، اثر انگشت تأییدشدهٔ گواهی؛ در حالت خالی TLS معمول بررسی می‌شود.',false)}`,'xui_connect');return;}
  if(a==='xui-refresh'){await xuiLoad();renderedSignature='';render();return;}
  if(a==='xui-create'||a==='xui-user'||a==='xui-inbound'){await xuiForm(a.split('-')[1]);return;}
  const record=(state.demo?demoXui():state.xui)?.records?.find(r=>r.id===el.dataset.id);
  if(a==='xui-edit'){if(!record)throw Error('قانون را دوباره دریافت کن.');await xuiForm(record.mode,record);return;}
  if(a==='xui-remove'){if(!record)throw Error('قانون را دوباره دریافت کن.');modal('حذف قانون خروجی',`<p>قانون اختصاصی ${esc(record.email||record.inbound_tag)} حذف می‌شود. کاربر و کانفیگ 3x-ui حفظ می‌شوند و تابع سایر قانون‌های پنل خواهند بود.</p>`,'xui_remove',{id:record.id});return;}
  if(a==='xui-recover'){modal('بازیابی عملیات ناقص','<p>ابتدا وضعیت واقعی 3x-ui بررسی می‌شود. فقط تنظیمات شناخته‌شدهٔ همین عملیات برگردانده می‌شوند؛ تغییر هم‌زمان دیگران بازنویسی نمی‌شود. گزارش بازیابی root-only نگه‌داری می‌شود.</p>','xui_recover');return;}
  if(a==='xui-disconnect'){modal('فراموش‌کردن اتصال API','<p>پس از حذف قانون‌های مدیریت‌شده، توکن ذخیره‌شده پاک می‌شود. خود 3x-ui و کاربران آن تغییر نمی‌کنند.</p>','xui_disconnect');return;}
}
async function xuiSubmit(a,data){
  if(state.demo){modal('پیش‌نمایش · چیزی ساخته نشده','<p>این فرم در پنل واقعی، API را بررسی و سپس تنظیمات را ثبت می‌کند. در پیش‌نمایش عملیات غیرفعال است.</p>');return;}
  const result=await perform(a,data);xuiView=null;await refresh(true);
  if(a==='xui_apply')modal('خروجی و قانون آماده است',`<p>${esc(result.message)}</p>${result.email?keyval('کاربر',mono(result.email)):''}${result.listen?keyval('SOCKS',mono(result.listen)):''}${result.outbound_tag?keyval('outbound',mono(result.outbound_tag)):''}${result.links?'<h3>لینک‌های کانفیگ · خصوصی</h3><pre class="log-output">'+esc(typeof result.links==='string'?result.links:JSON.stringify(result.links,null,2))+'</pre>':''}${result.links_warning?'<p class="notice">'+esc(result.links_warning)+'</p>':''}`);
  else{$('#modal').close();toast(result.message||'انجام شد.');}
  renderedSignature='';render();
}
document.addEventListener('click',e=>{const el=e.target.closest('[data-action^="xui-"]');if(!el)return;e.stopImmediatePropagation();if(busy)return;xuiAction(el.dataset.action,el).catch(error=>{if($('#modal').open)$('#form-error').textContent=error.message;toast(error.message,true);});});
document.addEventListener('change',e=>{if(action==='xui_apply'&&e.target.name==='inbound_id'&&extra.mode==='user')xuiClients(e.target.value);});
