// Dashboardin skripti. Merkkijonoissa olevat kaksoisaaltosulkeet korvataan valitun kielen teksteillä (L.cs).
(function(){
'use strict';
var ge=function(id){return document.getElementById(id);};
// Jos kaaviokirjasto puuttuu, muu näkymä toimii silti.
if(typeof Chart==='undefined'){
  window.Chart=function(el,cfg){this.data=(cfg&&cfg.data)||{labels:[],datasets:[{}]};this.options=(cfg&&cfg.options)||{};};
  window.Chart.prototype.update=function(){};window.Chart.prototype.destroy=function(){};
  window.Chart.defaults={font:{}};
}
var enc=function(s){return String(s===undefined||s===null?'':s).replace(/[&<>"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;','\'':'&#39;'}[c];});};

// Luvut HTML:ään: muu kuin luku ei pääse läpi
var num=function(v){return Number(v)||0;};
var state=JSON.parse(ge('__initial').textContent);
var alerts=JSON.parse(ge('__alerts').textContent);

var hist={};var HMAX=40;
function pushH(bssid,rssi){
  if(!hist[bssid])hist[bssid]=[];
  hist[bssid].push({t:Date.now(),v:rssi});
  if(hist[bssid].length>HMAX)hist[bssid].shift();
}
(state.Networks||[]).forEach(function(a){pushH(a.Bssid,a.Rssi);});

Chart.defaults.color='#9ca3af';
Chart.defaults.borderColor='#1e2840';
Chart.defaults.font.family='system-ui,sans-serif';
Chart.defaults.font.size=11;

function rssiCol(r){return r>=-50?'#10b981':r>=-60?'#3b82f6':r>=-70?'#f59e0b':r>=-80?'#f97316':'#ef4444';}
function barPct(r){return Math.max(2,Math.min(100,Math.round((r+100)/70*100)));}
function secName(s){return !s||s==='?'?'{{not_known}}':s;}
function secCls(s){return/3/.test(s)?'sec-wpa3':/Ent/.test(s)?'sec-wpa2':/2/.test(s)?'sec-wpa2':s==='WPA'?'sec-wpa':s==='Open'?'sec-open':'';}
function secCol(s){return/3/.test(s)?'#10b981':/2/.test(s)?'#3b82f6':s==='WPA'?'#f59e0b':s==='Open'?'#ef4444':'#6b7280';}

var AN={duration:400,easing:'easeOutQuart'};
var C={};
function buildCharts(){
  C.rssi=new Chart(ge('c-rssi'),{type:'bar',data:{labels:[],datasets:[{data:[],backgroundColor:[],borderRadius:5,borderWidth:0}]},options:{plugins:{legend:{display:false}},animation:AN,scales:{x:{ticks:{autoSkip:false}},y:{min:-100,max:-20,title:{display:true,text:'dBm'}}}}});
  C.ch=new Chart(ge('c-ch'),{type:'bar',data:{labels:[],datasets:[{data:[],backgroundColor:'#3b82f6',borderRadius:5,borderWidth:0}]},options:{plugins:{legend:{display:false}},animation:AN,scales:{y:{ticks:{stepSize:1}}}}});
  C.sec=new Chart(ge('c-sec'),{type:'doughnut',data:{labels:[],datasets:[{data:[],backgroundColor:[],borderWidth:2,borderColor:'#131826'}]},options:{plugins:{legend:{position:'bottom'}},animation:AN}});
  C.score=new Chart(ge('c-score'),{type:'bar',data:{labels:[],datasets:[{data:[],backgroundColor:'#3b82f6',borderRadius:5,borderWidth:0}]},options:{indexAxis:'y',scales:{y:{ticks:{autoSkip:false}}},plugins:{legend:{display:false}},animation:AN}});

  // ── DPI-analytiikka: Top Palvelut -piirakka ──────────────────
  C.services=new Chart(ge('c-services'),{
    type:'doughnut',
    data:{labels:[],datasets:[{data:[],backgroundColor:[
      '#3b82f6','#10b981','#f59e0b','#ef4444','#8b5cf6',
      '#06b6d4','#f97316','#84cc16','#ec4899','#6b7280'
    ],borderWidth:2,borderColor:'#131826'}]},
    options:{
      plugins:{legend:{position:'right',labels:{font:{size:10},color:'#9ca3af',boxWidth:12}}},
      animation:{duration:400}
    }
  });

  // ── DPI-analytiikka: Verkkoaktiivisuus aikajana ──────────────
  // 12 x 5 s = 60 s, pinottu kaaviotyyppi palvelukohtaisesti
  C.activity=new Chart(ge('c-activity'),{
    type:'bar',
    data:{labels:['-55','-50','-45','-40','-35','-30','-25','-20','-15','-10','-5','0'],datasets:[]},
    options:{
      plugins:{legend:{position:'bottom',labels:{font:{size:9},color:'#9ca3af',boxWidth:10}}},
      animation:{duration:200},
      scales:{
        x:{stacked:true,ticks:{font:{size:9},color:'#6b7280'}},
        y:{stacked:true,min:0,ticks:{stepSize:1,font:{size:9},color:'#6b7280'}}
      }
    }
  });
}

// ── DPI-analytiikkakaavioiden päivitys ────────────────────────
var SVC_COLORS=['#3b82f6','#10b981','#f59e0b','#ef4444','#8b5cf6','#06b6d4','#f97316','#84cc16','#ec4899','#6b7280'];

function updateAnalyticsCharts(){
  var obs=window._dpiObs||[];
  if(!C.services||!C.activity) return;

  // Piirakka: laske palvelukohtaiset esiintymät
  var counts={};
  obs.forEach(function(o){
    var k=o.ServiceName||'{{unknown}}';
    counts[k]=(counts[k]||0)+1;
  });
  // Järjestä laskevasti, max 9 + 'Muut'
  var entries=Object.keys(counts).map(function(k){return{k:k,v:counts[k]};})
    .sort(function(a,b){return b.v-a.v;});
  var top=entries.slice(0,9), rest=entries.slice(9);
  var labels=top.map(function(e){return e.k;}), data=top.map(function(e){return e.v;});
  if(rest.length>0){
    labels.push('{{other}} ('+rest.length+')');
    data.push(rest.reduce(function(s,e){return s+e.v;},0));
  }
  C.services.data.labels=labels;
  C.services.data.datasets[0].data=data;
  C.services.update('none');
  var total=obs.length;
  if(ge('svc-obs-count'))ge('svc-obs-count').textContent='{{observations}}'.replace('{0}',total);

  // Aikajana: 12 x 5 s pinottu per palvelu (max 5 palvelua + Muut)
  var now=Date.now();
  var topSvcs=entries.slice(0,5).map(function(e){return e.k;});
  var buckets={};
  topSvcs.concat(['{{other}}']).forEach(function(k){buckets[k]=new Array(12).fill(0);});

  obs.forEach(function(o){
    var age=now-new Date(o.LastSeen).getTime();
    var bi=Math.floor(age/5000);
    if(bi<0||bi>=12)return;
    var svc=o.ServiceName||'{{unknown}}';
    var key=topSvcs.indexOf(svc)>=0?svc:'{{other}}';
    buckets[key][11-bi]++;
  });

  var datasets=topSvcs.map(function(svc,idx){return{
    label:svc,
    data:buckets[svc],
    backgroundColor:SVC_COLORS[idx]||'#6b7280',
    borderWidth:0,borderRadius:2
  };});
  // Lisää 'Muut' vain jos sillä on dataa
  if(buckets['{{other}}'].some(function(v){return v>0;}))
    datasets.push({label:'{{other}}',data:buckets['{{other}}'],backgroundColor:'#6b7280',borderWidth:0,borderRadius:2});

  C.activity.data.datasets=datasets;
  C.activity.update('none');
}

var sortCol='Rssi',sortAsc=false,filterStr='';
document.querySelectorAll('thead th[data-col]').forEach(function(th){
  if(th.classList.contains('nosort'))return;
  th.addEventListener('click',function(){
    var col=th.dataset.col;
    if(sortCol===col)sortAsc=!sortAsc;
    else{sortCol=col;sortAsc=(col==='Ssid'||col==='Vendor');}
    document.querySelectorAll('thead th').forEach(function(t){t.classList.remove('sasc','sdesc');});
    th.classList.add(sortAsc?'sasc':'sdesc');
    renderTable(state.Networks||[]);
  });
});
ge('filter').addEventListener('input',function(e){
  filterStr=e.target.value.toLowerCase().trim();
  renderTable(state.Networks||[]);
});
function sortAps(aps){
  return aps.slice().sort(function(a,b){
    var av,bv;
    if(sortCol==='_int'){av=(a.CoChannelCount||0)+(a.AdjacentOverlapCount||0);bv=(b.CoChannelCount||0)+(b.AdjacentOverlapCount||0);}
    else{av=a[sortCol]!==null&&a[sortCol]!==undefined?a[sortCol]:'';bv=b[sortCol]!==null&&b[sortCol]!==undefined?b[sortCol]:'';}
    return av<bv?(sortAsc?-1:1):av>bv?(sortAsc?1:-1):0;
  });
}

function drawSpark(canvas,bssid){
  var h=hist[bssid]||[];
  var ctx=canvas.getContext('2d');
  var W=canvas.width,H=canvas.height;
  ctx.clearRect(0,0,W,H);
  if(h.length<2){ctx.fillStyle='#374151';ctx.fillRect(0,H/2-1,W,2);return;}
  var pts=h.slice(-30),step=W/(pts.length-1),MIN=-100,RNG=70;
  var lastCol=rssiCol(pts[pts.length-1].v);
  var g=ctx.createLinearGradient(0,0,0,H);
  g.addColorStop(0,'rgba(59,130,246,.25)');
  g.addColorStop(1,'rgba(59,130,246,0)');
  ctx.fillStyle=g;ctx.beginPath();
  pts.forEach(function(p,i){
    var x=i*step,y=H-Math.max(1,Math.min(H-1,(p.v-MIN)/RNG*H));
    if(i===0){ctx.moveTo(x,H);ctx.lineTo(x,y);}else ctx.lineTo(x,y);
  });
  ctx.lineTo((pts.length-1)*step,H);ctx.closePath();ctx.fill();
  ctx.strokeStyle=lastCol;ctx.lineWidth=1.5;ctx.lineJoin='round';ctx.beginPath();
  pts.forEach(function(p,i){
    var x=i*step,y=H-Math.max(1,Math.min(H-1,(p.v-MIN)/RNG*H));
    i===0?ctx.moveTo(x,y):ctx.lineTo(x,y);
  });
  ctx.stroke();
}

var prevRssi={};
function renderTable(aps){
  var fil=filterStr?aps.filter(function(a){return(a.Ssid||'').toLowerCase().indexOf(filterStr)>=0;}):aps;
  var srt=sortAps(fil);
  ge('net-count').textContent='('+srt.length+(filterStr?' / '+aps.length:'')+')';
  var tbody=ge('ap-tbody');
  var ex={};
  Array.from(tbody.querySelectorAll('tr[data-bssid]')).forEach(function(tr){ex[tr.dataset.bssid]=tr;});
  var frag=document.createDocumentFragment();
  srt.forEach(function(ap){
    var bssid=ap.Bssid||'';
    var pct=num(barPct(ap.Rssi)),bc=rssiCol(ap.Rssi),g=enc(ap.Grade||'F');
    var intv=num(ap.CoChannelCount)+num(ap.AdjacentOverlapCount);
    var intcls=intv>=4?'error':intv>=2?'warn':'muted';
    var util=ap.ChannelUtilization!=null?num(ap.ChannelUtilization)+'%':'--';
    var trend=ap.SignalTrend>1.5?'\u2191 +'+ap.SignalTrend.toFixed(1):ap.SignalTrend<-1.5?'\u2193 '+ap.SignalTrend.toFixed(1):'\u2192';
    var trcls=ap.SignalTrend>1.5?'success':ap.SignalTrend<-1.5?'error':'muted';
    var mesh=ap.MeshNote?(' <span class=\'muted small\'>'+enc(ap.MeshNote)+'</span>'):'';
    var connStar=ap.IsConnected?'<span class=\'success\'>\u2605</span> ':'';
    var tr=ex[bssid];var isNew=!tr;
    if(isNew){tr=document.createElement('tr');tr.dataset.bssid=bssid;}
    if(ap.IsConnected)tr.classList.add('conn-row');else tr.classList.remove('conn-row');
    if(evilBssidSet[bssid.toLowerCase()])tr.classList.add('evil-twin-row');
    else tr.classList.remove('evil-twin-row');
    if(!isNew&&prevRssi[bssid]!==undefined&&prevRssi[bssid]!==ap.Rssi){
      tr.classList.remove('flash');void tr.offsetWidth;tr.classList.add('flash');
    }
    prevRssi[bssid]=ap.Rssi;
    tr.innerHTML=
      '<td>'+connStar+enc(ap.Ssid||'{{hidden_ssid}}')+mesh+'</td>'+
      '<td class=\'mono grade-'+g+'\'>'+num(ap.Rssi)+' dBm</td>'+
      '<td><div class=\'rssi-wrap\'><div class=\'rssi-bar\' style=\'width:'+pct+'%;background:'+bc+'\'></div></div></td>'+
      '<td><canvas class=\'spark\' width=\'60\' height=\'22\' data-bssid=\''+enc(bssid)+'\'></canvas></td>'+
      '<td>'+enc(String(ap.Channel||'?'))+'</td>'+
      '<td class=\'muted\'>'+enc(ap.Band||'')+'</td>'+
      '<td class=\''+secCls(ap.Security||'')+'\'>'+enc(secName(ap.Security))+'</td>'+
      '<td class=\''+intcls+'\'>'+intv+'</td>'+
      '<td class=\'muted\'>'+util+'</td>'+
      '<td class=\'muted\'>\xb1'+(ap.SignalJitter||0).toFixed(1)+'</td>'+
      '<td class=\'accent\'>'+(ap.Score||0).toFixed(1)+'</td>'+
      '<td class=\''+trcls+'\'>'+trend+'</td>'+
      '<td class=\'muted small\'>'+enc(ap.Vendor||'')+'</td>';
    frag.appendChild(tr);
  });
  tbody.innerHTML='';tbody.appendChild(frag);
  tbody.querySelectorAll('canvas.spark').forEach(function(c){drawSpark(c,c.dataset.bssid);});
}

function renderCharts(aps){
  var top=aps.slice().sort(function(a,b){return a.Rssi-b.Rssi;}).slice(0,15);
  C.rssi.data.labels=top.map(function(a){return a.Ssid||'?';});
  C.rssi.data.datasets[0].data=top.map(function(a){return a.Rssi;});
  C.rssi.data.datasets[0].backgroundColor=top.map(function(a){return rssiCol(a.Rssi);});
  C.rssi.update();
  var chC={};
  aps.forEach(function(a){if(a.Channel>0)chC[a.Channel]=(chC[a.Channel]||0)+1;});
  var chK=Object.keys(chC).map(Number).sort(function(a,b){return a-b;});
  C.ch.data.labels=chK.map(function(k){return 'CH'+k;});
  C.ch.data.datasets[0].data=chK.map(function(k){return chC[k];});
  C.ch.update();
  var sec={};
  aps.forEach(function(a){var k=secName(a.Security);sec[k]=(sec[k]||0)+1;});
  var sK=Object.keys(sec).sort(function(a,b){return sec[b]-sec[a];});
  C.sec.data.labels=sK;
  C.sec.data.datasets[0].data=sK.map(function(k){return sec[k];});
  C.sec.data.datasets[0].backgroundColor=sK.map(secCol);
  C.sec.update();
  var sc=aps.slice().sort(function(a,b){return(b.Score||0)-(a.Score||0);}).slice(0,10);
  C.score.data.labels=sc.map(function(a){return a.Ssid||'?';});
  C.score.data.datasets[0].data=sc.map(function(a){return a.Score;});
  C.score.update();
}

var knownTs=new Set(alerts.map(function(a){return a.Time;}));
function renderAlerts(list){
  var sec=ge('alerts-section');
  if(!list||list.length===0){sec.hidden=true;return;}
  sec.hidden=false;
  ge('alert-badge').textContent='('+list.length+')';
  ge('alert-list').innerHTML=list.slice(0,30).map(function(a){
    var t=new Date(a.Time).toLocaleTimeString('{{locale}}');
    return '<div class=\'alert-row t'+enc(a.Type||'')+'\'>'+
      '<span class=\'alert-ts\'>'+t+'</span>'+
      '<span class=\'alert-type\'>'+enc(typeName(a.Type))+'</span>'+
      '<span>'+(a.Bssid&&a.Bssid!=='-'?devLabel(a.Bssid)+' \u2014 ':'')+enc(a.Message||'')+'</span></div>';
  }).join('');
}
function checkNew(list){
  if(!list)return;
  list.forEach(function(a){if(!knownTs.has(a.Time)){knownTs.add(a.Time);showToast(a);}});
}
function showToast(alert,cls){
  var el=document.createElement('div');
  var tc=cls||(alert.Type==='EvilTwin'?'tevil':alert.Type==='NewAP'?'tok':'');
  // Kayttaa BMP-merkkeja (alle U+FFFF) — ei JS-surrogaattipareja
  var ic=alert.Type==='EvilTwin'?'\u26A0':alert.Type==='WeakSignal'?'\u2193':
         alert.Type==='NewAP'?'\u2B50':alert.Type==='Roaming'?'\u21AA':'\u2139';
  el.className='toast '+tc;
  el.innerHTML='<div class=\'toast-hd\'>'+ic+' '+enc(typeName(alert.Type))+'</div>'+
               '<div class=\'muted\'>'+enc(alert.Message||'')+'</div>';
  ge('toasts').appendChild(el);
  setTimeout(function(){
    el.classList.add('tout');
    setTimeout(function(){el.remove();},260);
  },4500);
}

function updateScan(d){
  var pill=ge('scan-pill'),dot=ge('scan-dot'),lbl=ge('scan-label');
  var run=!!d.IsScanRunning;
  pill.classList.toggle('running',run);
  dot.classList.toggle('running',run);
  var s=d.ScanStatus||'';
  lbl.textContent=run?'{{scanning}}':d.ScanOutcome==='Ok'?'{{ready}} \u2713':d.ScanOutcome==='Error'?'{{error}} \u26A0':'{{standby}}';
  lbl.title=s;
}
function updateSpeed(sp){
  if(!sp)return;
  ge('s-ping').textContent=sp.PingMs<0?'\u2014':Math.round(sp.PingMs)+'';
  ge('s-dl').textContent=sp.ThroughputKBs>0?(function(m){return m<10?m.toLocaleString('{{locale}}',{maximumFractionDigits:1}):Math.round(m)+'';})(sp.ThroughputKBs*8192/1e6):'\u2014';
  var sb=ge('speed-btn'),dl=ge('s-dl');
  sb.disabled=!!sp.IsTesting;sb.textContent=sp.IsTesting?'{{speed_running}}':'{{speed_measure}}';
  dl.title=sp.TestError?'{{speed_failed}}: '+sp.TestError:sp.TestedAt?'{{speed_tested}}'.replace('{0}',new Date(sp.TestedAt).toLocaleString('{{locale}}')).replace('{1}',Math.round(sp.TestMegabytes)):'{{speed_never}}';
  if(sp.TestError&&sp.TestedAt!==speedErr){speedErr=sp.TestedAt;alert('{{speed_failed_alert}}: '+sp.TestError);}
  ge('s-ping').style.color=sp.PingMs>100?'var(--warn)':sp.PingMs>30?'var(--accent)':'var(--success)';
}

function render(d){
  (d.Networks||[]).forEach(function(a){if(a.Ssid==='<piilotettu>')a.Ssid='{{hidden_ssid}}';});
  if(!d)return;
  var aps=d.Networks||[];
  aps.forEach(function(a){pushH(a.Bssid,a.Rssi);});
  if(d.Timestamp)ge('ts').textContent=new Date(d.Timestamp).toLocaleString('{{locale}}');
  if(d.BestChannel)ge('best-ch').textContent=d.BestChannel;
  ge('s-total').textContent=aps.length;
  ge('s-wpa3').textContent=aps.filter(function(a){return/3/.test(a.Security||'');}).length;
  ge('s-open').textContent=aps.filter(function(a){return a.Security==='Open';}).length;
  ge('s-alerts').textContent=d.AlertCount||0;
  renderTable(aps);
  renderCharts(aps);
  updateScan(d);
  updateSpeed(d.Speed);
  if(d.RecentAlerts)checkNew(d.RecentAlerts);
  updateSecurityPanel(d);
  updateForensicPanels(d);
  updateAnalyticsCharts();
}

/* ── Tietoturvapaneeli ─────────────────────────────────────────── */
var deauthAccum=[],evilBssidSet={},deauthChart=null;

function updateSecurityPanel(d){
  var level=d.ActiveAttackLevel||0;
  var deauths=d.RecentDeauths||[];
  var etAlerts=d.EvilTwinAlerts||[];
  var etBssids=d.EvilTwinBssids||[];
  var traffic=d.TrafficLog||[];
  // Kumuloi deauth-tapahtumat 60 s ikkunaan
  deauths.forEach(function(e){
    var key=e.Time+'|'+e.SenderBssid;
    if(!deauthAccum.find(function(x){return x._key===key;})){e._key=key;deauthAccum.push(e);}
  });
  var cut=Date.now()-60000;
  deauthAccum=deauthAccum.filter(function(e){return new Date(e.Time).getTime()>cut;});
  updateAttackBanner(level,d.AttackSummary||'');
  renderDeauthPanel(deauthAccum);
  renderEvilTwinPanel(etAlerts,etBssids);
  renderTrafficPanel(traffic);
}

function updateAttackBanner(level,summary){
  var banner=ge('attack-banner');if(!banner)return;
  if(level===0){banner.className='attack-banner hidden';return;}
  banner.className='attack-banner lvl'+level;
  ge('attack-title').className='attack-title lvl'+level;
  ge('attack-level-badge').className='attack-level-badge badge-lvl'+level;
  var labels={3:'{{confirmed_caps}}',2:'{{likely_caps}}',1:'{{suspected_caps}}'};
  ge('attack-level-badge').textContent=labels[level]||'';
  var titles={3:'⚠ {{attack_title_3}}',2:'⚠ {{attack_title_2}}',1:'⚠ {{attack_title_1}}'};
  ge('attack-title').textContent=titles[level]||'{{attack}}';
  ge('attack-msg').textContent=summary.length>120?summary.substring(0,117)+'...':summary;
}

function renderDeauthPanel(events){
  var badge=ge('deauth-count-badge');if(badge)badge.textContent=events.length||'';
  var now=Date.now();
  var buckets=new Array(12).fill(0),bcast=new Array(12).fill(0);
  events.forEach(function(e){
    var bi=Math.floor((now-new Date(e.Time).getTime())/5000);
    if(bi>=0&&bi<12){buckets[11-bi]++;if(e.IsBroadcast)bcast[11-bi]++;}
  });
  var canvas=ge('c-deauth');if(!canvas)return;
  if(!deauthChart){
    deauthChart=new Chart(canvas,{type:'bar',
      data:{labels:['-55','-50','-45','-40','-35','-30','-25','-20','-15','-10','-5','0'],
        datasets:[
          {label:'Deauth',data:buckets,backgroundColor:'rgba(245,158,11,.7)',borderRadius:3,borderWidth:0},
          {label:'Broadcast',data:bcast,backgroundColor:'rgba(239,68,68,.9)',borderRadius:3,borderWidth:0}
        ]},
      options:{plugins:{legend:{position:'bottom',labels:{font:{size:9},color:'#9ca3af'}}},
        animation:{duration:200},
        scales:{x:{ticks:{font:{size:9},color:'#6b7280'}},y:{min:0,ticks:{stepSize:1,font:{size:9},color:'#6b7280'}}}}
    });
  } else {
    deauthChart.data.datasets[0].data=buckets;
    deauthChart.data.datasets[1].data=bcast;
    deauthChart.update('none');
  }
  var list=ge('deauth-list');if(!list)return;
  var recent=events.slice().sort(function(a,b){return new Date(b.Time)-new Date(a.Time);}).slice(0,8);
  list.innerHTML=recent.map(function(e){
    var t=new Date(e.Time).toLocaleTimeString('{{locale}}');
    var cls=e.IsBroadcast?'broadcast':'deauth',lbl=e.IsBroadcast?'BROADCAST':e.IsDeauth?'Deauth':'Disassoc';
    var pmfTag=e.IsFrameProtected?'':(!e.IsFrameProtected&&e.SenderBssid?'':' ');
    return '<div class="sec-row"><span class="sec-ts">'+t+'</span>'+
      '<span class="sec-lbl '+cls+'">'+lbl+'</span>'+
      '<span class="sec-detail">'+enc(e.SenderBssid||'')+' → '+enc(e.TargetMac||'')+
      ' ('+enc(e.ReasonText||'Reason '+num(e.ReasonCode))+')</span></div>';
  }).join('');
}

function renderEvilTwinPanel(etAlerts,etBssids){
  evilBssidSet={};
  etBssids.forEach(function(b){evilBssidSet[b.toLowerCase()]=true;});
  var badge=ge('et-count-badge');if(badge)badge.textContent=etAlerts.length||'';
  var list=ge('eviltwin-list');if(!list)return;
  if(!etAlerts.length){list.innerHTML='<div class="sec-row muted">{{no_findings}}</div>';return;}
  var confLbl={3:'{{confirmed_caps}}',2:'{{likely}}',1:'{{suspected}}'};
  var confCls={3:'et-conf-3',2:'et-conf-2',1:'et-conf-1'};
  list.innerHTML=etAlerts.map(function(et){
    var t=new Date(et.DetectedAt).toLocaleTimeString('{{locale}}');
    var cl=confCls[et.ConfidenceLevel]||'et-conf-1',lbl=confLbl[et.ConfidenceLevel]||'?';
    return '<div class="sec-row"><span class="sec-ts">'+t+'</span>'+
      '<span class="'+cl+'">'+enc(lbl)+'</span>'+
      '<span class="sec-detail"><b>'+enc(et.Ssid||'?')+'</b> &mdash; '+enc(et.Reason||'')+
      '<br><span class="muted">'+enc(et.SuspectBssid||'?')+'</span></span></div>';
  }).join('');
}

/* ── Forensiikka- ja estopaneelit ───────────────────────────── */
function updateForensicPanels(d){
  renderPcapPanel(d.PcapActiveCount||0, d.PcapRecentFiles||[]);
  renderRouterPanel(d.Blocks||[]);
  renderEapolPanel(d.EapolSummary||[], d.EapolStatus||'');
  renderHoneypotPanel(d.HoneypotEvents||[]);
  renderTiPanel(d.ThreatIntelStatus||'', d.ThreatIntelHits||[]);
  renderSsidChangePanel(d.SsidChangeAlerts||[]);
  // Nämä kortit eivät voi nähdä mitään ilman monitor-tilaa, joten tyhjä lista ei kerro turvallisuudesta
  if(d.Coverage&&!d.Coverage.Has80211Management){
    [['deauth-list',d.RecentDeauths],['eapol-list',d.EapolSummary],['honeypot-list',d.HoneypotEvents]].forEach(function(p){
      var el=ge(p[0]);
      if(el&&!(p[1]||[]).length)el.innerHTML='<div class="sec-row muted">'+(d.MonitorNote?enc(d.MonitorNote):'{{needs_monitor}}')+'</div>';
    });
  }
}

// ── PCAP: vilkkuva piste + tiedostolista ──────────────────────
function renderPcapPanel(activeCount, files){
  var dot=ge('pcap-dot'); var badge=ge('pcap-active-badge');
  var row=ge('pcap-active-row'); var list=ge('pcap-list');
  if(!dot)return;
  if(activeCount>0){
    dot.className='pcap-dot-on';
    if(badge)badge.textContent=activeCount;
    if(row)row.classList.remove('hidden');
  } else {
    dot.className='pcap-dot-off';
    if(badge)badge.textContent='';
    if(row)row.classList.add('hidden');
  }
  if(!list)return;
  if(!files.length){
    list.innerHTML='<div class="sec-row muted">{{no_files}} &mdash; EnableAutoCapture=false</div>';
    return;
  }
  list.innerHTML=files.map(function(f){
    return '<div class="sec-row"><span class="sec-detail">'+enc(f)+'</span></div>';
  }).join('');
}

// ── Reititinblokkaukset ───────────────────────────────────────
var blockStates={Recommended:'{{block_recommended}}',Pending:'{{block_pending}}',Blocked:'{{block_blocked}}',Failed:'{{block_failed}}',Undone:'{{block_undone}}'};
var blockNotes={spoofable:'{{block_note_spoofable}}',limit:'{{block_note_limit}}',undone:'{{block_note_undone}}'};
var blocksUndoing={};
function renderRouterPanel(blocks){
  var badge=ge('router-badge'); var list=ge('router-list');
  var active=blocks.filter(function(b){return b.State==='Blocked';}).length;
  if(badge)badge.textContent=active||'';
  if(!list)return;
  if(!blocks.length){
    list.innerHTML='<div class="sec-row muted">{{no_blocks}}</div>';
    return;
  }
  var hm=function(t){return new Date(t).toLocaleTimeString('{{locale}}',{hour:'2-digit',minute:'2-digit'});};
  list.innerHTML=blocks.map(function(b){
    var on=b.State==='Blocked', busy=blocksUndoing[b.Id];
    var info=[b.Reason,blockNotes[b.Note],b.Partial?'{{block_partial}}':'',on&&b.ExpiresAt?'{{block_until}}'.replace('{0}',hm(b.ExpiresAt)):'']
      .filter(Boolean).map(enc).join(' &middot; ');
    return '<div class="sec-row" style="flex-wrap:wrap"><span class="muted">'+hm(b.Time)+'</span> <b>'+enc(blockStates[b.State]||b.State)+'</b> '
      +devLabel(b.Mac)
      +(on?' <button class="dev-btn untrust" '+(busy?'disabled ':'')+'onclick="undoBlock(\''+enc(b.Id)+'\')">{{block_undo}}</button>':'')
      +'<div class="muted small" style="flex:1 0 100%;white-space:normal;overflow-wrap:anywhere">'+info+'</div></div>';
  }).join('');
}
function undoBlock(id){
  blocksUndoing[id]=true;
  fetch('/api/blocks/undo',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:id})})
  .then(function(r){return r.json();}).then(function(d){if(d.error)throw new Error(d.error);})
  .catch(function(e){alert(e.message);})
  .then(function(){delete blocksUndoing[id];});
}

// ── EAPOL / Handshake-aktiivisuus ────────────────────────────
function renderEapolPanel(summary, status){
  var badge=ge('eapol-badge'); var list=ge('eapol-list'); var stat=ge('eapol-status');
  var suspicious=summary.filter(function(e){return e.Suspicious;});
  if(badge)badge.textContent=suspicious.length>0?suspicious.length:'';
  if(stat)stat.textContent=status||'';
  if(!list)return;
  if(!summary.length){
    list.innerHTML='<div class="sec-row muted">{{no_eapol}}</div>';
    return;
  }
  list.innerHTML=summary.slice(0,8).map(function(e){
    var cls=e.Suspicious?'eapol-suspicious':'eapol-normal';
    var icon=e.Suspicious?'&#9888; ':'';
    return '<div class="sec-row"><span class="sec-ts">'+enc(e.DistinctAps)+'AP</span>'+
      '<span class="sec-detail '+cls+'">'+icon+enc(e.ClientMac)+'</span></div>';
  }).join('');
}

// ── Honeypot-havainnot ────────────────────────────────────────
function renderHoneypotPanel(events){
  var badge=ge('honeypot-badge'); var list=ge('honeypot-list');
  if(badge)badge.textContent=events.length||'';
  if(!list)return;
  if(!events.length){
    list.innerHTML='<div class="sec-row muted">{{no_findings_trap}}</div>';
    return;
  }
  list.innerHTML=events.slice(0,8).map(function(e){
    var t=new Date(e.Time).toLocaleTimeString('{{locale}}');
    return '<div class="sec-row honeypot-row">'+
      '<span class="sec-ts">'+t+'</span>'+
      '<span class="sec-lbl">'+enc(e.Kind||'Probe')+'</span>'+
      '<span class="sec-detail">'+enc(e.SourceMac||'?')+
      ' &rarr; '+enc(e.TargetSsid||'?')+'</span></div>';
  }).join('');
}

function renderTiPanel(status, hits){
  var badge=ge('ti-badge'); var list=ge('ti-list'); var st=ge('ti-status');
  if(st)st.textContent=status||'' ;
  var threats=(hits||[]).filter(function(h){return h.Level!=='Clean';});
  if(badge){ badge.textContent=threats.length||''; badge.className='sec-badge '+(threats.some(function(h){return !h.IsLowRisk;})?'error':''); }
  if(!list)return;
  if(!threats.length){ list.innerHTML='<div class="sec-row muted">{{no_threats}}</div>'; return; }
  list.innerHTML=threats.slice(0,15).map(function(h){
    var d=document.createElement('div');
    d.className='sec-row '+(h.Level==='Malicious'?'ti-malicious':'ti-suspicious');
    d.style.cssText='flex-direction:column;align-items:flex-start;gap:3px;padding:6px';
    var t=new Date(h.Timestamp).toLocaleTimeString('{{locale}}');
    var x=[];
    if(h.Country)    x.push('<b style="color:#38bdf8">'+enc(h.Country)+'</b>');
    if(h.Org)        x.push('<span style="opacity:.8;font-size:.8em">'+enc(h.Org)+'</span>');
    if(h.BgpPrefix)  x.push('<span style="opacity:.7;font-size:.8em">BGP:'+enc(h.BgpPrefix)+'</span>');
    if(h.IsTor)      x.push('<span style="background:#b91c1c;color:#fff;padding:1px 5px;border-radius:3px;font-size:.75em">TOR</span>');
    if(h.VtMalicious>0) x.push('<span style="background:#b45309;color:#fff;padding:1px 5px;border-radius:3px;font-size:.75em">VT '+num(h.VtMalicious)+'/'+num(h.VtTotal)+'</span>');
    if(h.PulseCount>0)  x.push('<span style="background:#0f766e;color:#fff;padding:1px 5px;border-radius:3px;font-size:.75em">OTX '+num(h.PulseCount)+'</span>');
    if(h.AbuseScore>0)  x.push('<span style="background:#be123c;color:#fff;padding:1px 5px;border-radius:3px;font-size:.75em">Abuse '+num(h.AbuseScore)+'%</span>');
    var hops='' ;
    if(h.Hops&&h.Hops.length){ hops='<div style="font-size:.72em;color:#94a3b8;margin-top:2px">'+h.Hops.map(function(hop){ var ms=hop.Ms<0?'*':(hop.Ms.toFixed(0)+'ms'); return num(hop.Ttl)+'. '+enc(hop.Host||hop.Ip)+' '+ms; }).join(' &rarr; ')+'</div>'; }
    var lvl=h.Level==='Malicious'?'{{malicious}}':h.IsLowRisk?'{{low_risk}}':'{{suspicious}}';
    d.innerHTML='<div>'+t+'  <b>'+lvl+'</b>  '+(h.ProcessName?enc(h.ProcessName)+' &rarr; ':'')+enc(h.ServerName?h.ServerName+' ('+h.Domain+')':h.Domain||'')+'  <span style="opacity:.6">'+enc(h.Source||'')+'</span></div>'+
      (x.length?'<div style="display:flex;flex-wrap:wrap;gap:3px;margin-top:2px">'+x.join('')+'</div>':'' )+hops;
    return d.outerHTML;
  }).join(''  );
}

/* ── Vaalea teema ──────────────────────────────────────────────── */
(function(){
  var saved=localStorage.getItem('wap-theme');
  if(saved==='light'){document.body.classList.add('light');}
  var btn=document.getElementById('theme-btn');
  if(btn) btn.textContent=saved==='light'?'🌙 {{dark}}':'☀ {{light}}';
})();
function toggleTheme(){
  var isLight=document.body.classList.toggle('light');
  localStorage.setItem('wap-theme',isLight?'light':'dark');
  var btn=document.getElementById('theme-btn');
  if(btn) btn.textContent=isLight?'🌙 {{dark}}':'☀ {{light}}';
}
/* ── Modal ─────────────────────────────────────────────────────── */
function openModal(title,bodyHtml){
  var ov=document.getElementById('modal-overlay');
  document.getElementById('modal-title').textContent=title;
  document.getElementById('modal-body').innerHTML=bodyHtml;
  if(ov){ov.classList.add('open');}
  document.addEventListener('keydown',escModal);
}
function closeModal(){
  var ov=document.getElementById('modal-overlay');
  if(ov){ov.classList.remove('open');}
  document.removeEventListener('keydown',escModal);
}
function escModal(e){if(e.key==='Escape'){closeModal();closeSettings();}}
// ── Konfiguraatiopaneeli ─────────────────────────────────────
function openSettings(){
  fetch('/api/config').then(r=>r.json()).then(cfg=>{
    sv('c_scanInterval',cfg.MinScanIntervalSeconds);
    sv('c_rssiThreshold',cfg.RssiAlertThreshold);
    sv('c_rssiClear',cfg.RssiAlertClearThreshold);
    sv('c_alertCooldown',cfg.AlertCooldownSeconds);
    sv('c_discord',cfg.DiscordWebhookUrl||'');
    sv('c_slack',cfg.SlackWebhookUrl||'');
    sv('c_smtpHost',cfg.SmtpHost||'');
    sv('c_smtpPort',cfg.SmtpPort||587);
    sv('c_smtpTo',cfg.SmtpTo||'');
    var tiEl=ge('c_enableTI'); if(tiEl)tiEl.checked=!!cfg.EnableThreatIntel;
    var ipEl=ge('c_ipRep'); if(ipEl)ipEl.checked=!!cfg.EnableIpReputation;
    var acEl=ge('c_autoCapture'); if(acEl)acEl.checked=!!cfg.EnableAutoCapture;
    sv('c_captureRetention',cfg.CaptureRetentionDays||30);
    sv('c_captureMaxSize',cfg.CaptureMaxDirectorySizeMb||500);
    var st=ge('cfg-status'); if(st)st.className='cfg-status';
    var o=ge('cfg-overlay'); if(o)o.className='open';
  }).catch(function(err){alert('{{settings_load_failed}}: '+err);});
}
function closeSettings(){
  var o=ge('cfg-overlay'); if(o)o.className='';
}

// ── Laiterekisteri ─────────────────────────────────────────
function setLanguage(){
  fetch('/api/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({Language:'{{other_lang}}'})})
  .then(function(r){return r.json();}).then(function(d){if(d.error)throw new Error(d.error);location.reload();})
  .catch(function(e){alert('{{language_failed}}: '+e.message);});
}
var speedAsked=false,speedErr=null;
function runSpeedTest(){
  if(!speedAsked&&!confirm('{{speed_confirm}}'))return;
  speedAsked=true;
  var b=ge('speed-btn');b.disabled=true;b.textContent='{{speed_running}}';
  fetch('/api/speedtest',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})
  .then(function(r){if(!r.ok&&r.status!==409)throw new Error(r.status);})
  .catch(function(e){b.disabled=false;b.textContent='{{speed_measure}}';alert('{{speed_not_started}}: '+e.message);});
}
var devNames={};
// Laitteen oma nimi MAC-osoitteen tilalla, osoite n\u00e4kyy viem\u00e4ll\u00e4 hiiri p\u00e4\u00e4lle
function devLabel(mac){
  var n=devNames[(mac||'').toUpperCase()];
  return n?'<b title="'+enc(mac)+'">'+enc(n)+'</b>':enc(mac||'');
}
function reloadDevices(){return fetch('/api/devices').then(function(r){return r.json();}).then(renderDevices);}
function renameDevice(mac){
  var name=prompt('{{rename_prompt}}'.replace('{0}',mac),devNames[mac.toUpperCase()]||'');
  if(name===null)return;
  fetch('/api/device-name',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mac:mac,name:name})})
  .then(function(r){if(!r.ok)throw new Error(r.status);return reloadDevices();})
  .then(function(){renderAlerts(alerts.slice().reverse());loadHistory();})
  .catch(function(e){alert('{{rename_failed}}: '+e.message);});
}
function renderDevices(devices){
  devNames={};
  (devices||[]).forEach(function(d){var n=d.Name||(d.IsThisComputer?'{{this_computer}}':'');if(n)devNames[(d.MacAddress||'').toUpperCase()]=n;});
  var wrap=ge('devices-table-wrap');
  if(!wrap||!devices||!devices.length){
    if(wrap) wrap.innerHTML='<p style="opacity:.5">{{no_devices}}</p>';
    return;
  }
  var html='<table class="dev-table"><thead><tr>'
    +'<th>MAC</th><th>{{vendor}}</th><th>{{ssid_name}}</th><th>IP</th>'
    +'<th>{{seen}}</th><th>{{ports}}</th><th>{{state}}</th><th>{{actions}}</th>'
    +'</tr></thead><tbody>';
  devices.forEach(function(d){
    var ports='';
    if(d.OpenPorts){try{var p=JSON.parse(d.OpenPorts);ports=p.length?p.join(', '):'-';}catch(e){ports=d.OpenPorts;}}
    var trusted=d.Trusted;
    var lastSeen=d.LastSeen?d.LastSeen.substring(0,16).replace('T',' '):'';
    var mac=enc(d.MacAddress||'');
    var ip=enc(d.LastIp||'');
    html+='<tr>'
      +'<td style="font-family:monospace">'+mac+'</td>'
      +'<td>'+enc(vendorName(d))+'</td>'
      +'<td>'+(d.Name||d.IsThisComputer?devLabel(d.MacAddress)+(d.Hostname?' <span class="muted">'+enc(d.Hostname)+'</span>':''):enc(d.Hostname||'-'))
      +'<button class="dev-btn name" title="{{name_device}}" aria-label="{{name_device}} '+mac+'" onclick="renameDevice(\''+mac+'\')">&#9998;</button></td>'
      +'<td>'+ip+'</td>'
      +'<td style="white-space:nowrap">'+enc(lastSeen)+'</td>'
      +'<td class="ports">'+enc(ports)+'</td>'
      +'<td>'+(trusted?'\u2713 {{trusted}}':'\u2717 {{unknown}}')+'</td>'
      +'<td style="white-space:nowrap">'
      +(ip?'<button class="dev-btn scan" onclick="scanDevice(\''+ip+'\',\''+mac+'\')">&#128269; {{scan_verb}}</button>':'')
      +(trusted
        ?'<button class="dev-btn untrust" onclick="trustDevice(\''+mac+'\',false)">{{remove_trust}}</button>'
        :'<button class="dev-btn trust" onclick="trustDevice(\''+mac+'\',true)">\u2713 {{trust}}</button>')
      +'</td></tr>';
  });
  html+='</tbody></table>';
  wrap.innerHTML=html;
}
// Puhelimet vaihtavat MAC-osoitteensa satunnaiseksi: toinen heksamerkki on silloin 2, 6, A tai E
function vendorName(d){
  if(d.Vendor&&d.Vendor!=='Unknown')return d.Vendor;
  return /^.[26AE]/i.test(d.MacAddress||'')?'{{random_mac}}':'{{unknown}}';
}
function scanDevice(ip,mac){
  var useIp=ip;
  var btn=event.target;btn.textContent='...';btn.disabled=true;
  fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({ip:useIp,mac:mac})})
  .then(function(r){if(!r.ok)throw new Error(r.status);return r.json();})
  .then(function(){
    btn.textContent='\u2713 '+useIp;
    setTimeout(function(){btn.innerHTML='&#128269; {{scan_verb}}';btn.disabled=false;},4000);
  })
  .catch(function(){btn.textContent='\u2717';btn.disabled=false;});
}
function trustDevice(mac,trusted){
  fetch('/api/trust',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({mac:mac,trusted:trusted?'true':'false'})})
  .then(reloadDevices);
}

// ── H\u00e4lytyshistoria ───────────────────────────────────────
var histLatest=null,histMax=0;
var typeNames={EvilTwin:'{{type_EvilTwin}}',DeauthBroadcast:'{{type_DeauthBroadcast}}',DeauthStorm:'{{type_DeauthStorm}}',ArpPoisoning:'{{type_ArpPoisoning}}',
  RogueDhcp:'{{type_RogueDhcp}}',RogueRA:'{{type_RogueRA}}',RogueDHCPv6:'{{type_RogueDHCPv6}}',CorrelatedThreat:'{{type_CorrelatedThreat}}',
  EapolAttack:'{{type_EapolAttack}}',DnsTunnel:'{{type_DnsTunnel}}',Beaconing:'{{type_Beaconing}}',CaptivePortal:'{{type_CaptivePortal}}',
  ThreatIntel:'{{threat_intel}}',ThreatIntelLow:'{{type_ThreatIntelLow}}',NewDevice:'{{type_NewDevice}}',NewAP:'{{type_NewAP}}',NewPort:'{{type_NewPort}}',
  PortScan:'{{type_PortScan}}',CaptureLost:'{{type_CaptureLost}}',CaptureRestored:'{{type_CaptureRestored}}',JA3Malware:'{{type_JA3Malware}}',WeakSignal:'{{type_WeakSignal}}',DeviceFlood:'{{type_DeviceFlood}}',AddressConflict:'{{type_AddressConflict}}',Roaming:'{{type_Roaming}}',RoamSuggestion:'{{type_RoamSuggestion}}',
  ChannelRecommendation:'{{type_ChannelRecommendation}}',Anomaly_TRAFFIC_SPIKE:'{{type_Anomaly_TRAFFIC_SPIKE}}',Anomaly_NIGHT_ACTIVITY:'{{type_Anomaly_NIGHT_ACTIVITY}}',
  Anomaly_ARP_SWEEP:'{{type_Anomaly_ARP_SWEEP}}',Anomaly_DNS_EXPLOSION:'{{type_Anomaly_DNS_EXPLOSION}}',Anomaly_DATA_EXFIL:'{{type_Anomaly_DATA_EXFIL}}'};
function typeName(t){return typeNames[t]||t||'';}
function loadHistory(){
  var url='/api/history?days='+ge('hist-days').value+'&severity='+ge('hist-sev').value+'&resolved='+(ge('hist-resolved').checked?1:0);
  return fetch(url).then(function(r){if(!r.ok)throw new Error(r.status);return r.json();}).then(renderHistory)
  .catch(function(e){ge('hist-list').innerHTML='<div class="sec-row muted">{{history_failed}} ('+enc(e.message)+')</div>';});
}
function renderHistory(list){
  ge('history-section').hidden=false;
  ge('hist-count').textContent='('+(list.length>=200?'{{latest_200}}':list.length)+')';
  var open=list.filter(function(i){return !i.Resolved;});
  histMax=open.reduce(function(m,i){return Math.max(m,i.Id);},0);
  ge('hist-all').hidden=!open.length;
  if(!list.length){ge('hist-list').innerHTML='<div class="sec-row muted">{{history_empty}}</div>';return;}
  ge('hist-list').innerHTML='<table class="dev-table"><thead><tr><th>{{time}}</th><th>{{severity}}</th><th>{{type}}</th><th>{{device}}</th><th>{{description}}</th><th></th></tr></thead><tbody>'+
  list.map(function(i){
    return '<tr'+(i.Resolved?' class="done"':'')+'><td style="white-space:nowrap">'+new Date(i.Time).toLocaleString('{{locale}}',{day:'numeric',month:'numeric',hour:'2-digit',minute:'2-digit'})+'</td>'
      +'<td class="sev'+(i.Severity|0)+'">'+(i.Severity>=3?'{{sev3}}':i.Severity===2?'{{sev2}}':'{{sev1}}')+'</td>'
      +'<td>'+enc(typeName(i.Category))+'</td><td>'+(i.MacAddress&&i.MacAddress!=='-'?devLabel(i.MacAddress):'')+'</td><td>'+enc(i.Detail||'')+'</td>'
      +'<td>'+(i.Resolved?'\u2713':'<button class="dev-btn trust" onclick="resolveIncident('+(i.Id|0)+')">{{resolve}}</button>')+'</td></tr>';
  }).join('')+'</tbody></table>';
}
function postResolve(body){
  fetch('/api/history/resolve',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})
  .then(function(r){if(!r.ok)throw new Error(r.status);return loadHistory();})
  .catch(function(e){alert('{{resolve_failed}}: '+e.message);});
}
function resolveIncident(id){postResolve({id:String(id)});}
function resolveAll(){if(histMax&&confirm('{{resolve_all_confirm}}'))postResolve({upTo:String(histMax)});}

function startPcap(){
  var btn=ge('pcap-btn');
  if(btn){btn.innerHTML='&#9679; {{recording}}';btn.style.background='#dc2626';btn.disabled=true;}
  fetch('/api/pcap',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({reason:'Manual-'+new Date().toISOString().substring(11,19)})})
  .then(function(r){return r.json();})
  .then(function(d){
    if(d.error){
      alert('{{pcap_error}}: '+d.error);
      if(btn){btn.innerHTML='&#128249; PCAP';btn.style.background='';btn.disabled=false;}
    } else {
      setTimeout(function(){
        if(btn){btn.innerHTML='&#128249; PCAP';btn.style.background='';btn.disabled=false;}
      },10000);
    }
  })
  .catch(function(e){
    alert('{{error}}: '+e);
    if(btn){btn.innerHTML='&#128249; PCAP';btn.style.background='';btn.disabled=false;}
  });
}

// ── Coverage / Visibility -paneeli ──────────────────────────
function updateCoverage(d){
  if(!d||!d.SensorCoverages) return;
  var sensEl=ge('coverage-sensors');
  var matEl=ge('coverage-matrix');
  var blEl=ge('coverage-blindspots');
  if(!sensEl||!matEl||!blEl) return;

  // Sensor chips
  sensEl.innerHTML='';
  d.SensorCoverages.forEach(function(s){
    var chip=document.createElement('div');
    chip.className='sensor-chip '+(s.IsRunning?'active':'inactive');
    chip.innerHTML='<span class="dot"></span>'
      +'<span>'+enc(s.Name)+'</span>'
      +(s.IsRunning?'<span style="opacity:.7;font-weight:400">'+enc(s.Status)+'</span>':'');
    chip.title=(s.InterfaceName||'')+'\nFed: '+(s.FedModules||[]).join(', ');
    sensEl.appendChild(chip);
  });

  // Coverage matrix
  var cov=d.Coverage;
  if(!cov){ matEl.innerHTML=''; return; }
  var items=[
    {ok:cov.Has80211Management, label:'802.11 Management', icon:'📡'},
    {ok:cov.HasDns,             label:'{{dns_queries}}',       icon:'🔍'},
    {ok:cov.HasTls,             label:'TLS/SNI',           icon:'🔒'},
    {ok:cov.HasArp,             label:'ARP',               icon:'🔗'},
    {ok:cov.HasDhcp,            label:'DHCP',              icon:'📋'},
    {ok:cov.HasEapol,           label:'EAPOL/802.1X',      icon:'🔑'},
    {ok:cov.HasProcessContext,  label:'{{process_context}}',  icon:'⚙'},
    {ok:cov.HasEncrypted,       label:'{{encrypted_traffic}}',  icon:'🛡'},
  ];
  matEl.innerHTML=items.map(function(it){
    return '<div class="cov-item '+(it.ok?'ok':'missing')+'">'
      +'<span class="cov-icon">'+it.icon+'</span>'
      +'<span>'+(it.ok?'✓':'✗')+' '+enc(it.label)+'</span></div>';
  }).join('');

  // Blind spots
  var spots=cov.BlindSpots||[];
  if(spots.length>0){
    blEl.className='coverage-blindspots visible';
    blEl.innerHTML='⚠ {{blind_spots}}:<br>'
      +spots.map(function(s){return '• '+enc(s);}).join('<br>');
  } else {
    blEl.className='coverage-blindspots';
  }
}

function saveSettings(){
  var payload={
    MinScanIntervalSeconds:    gn('c_scanInterval'),
    RssiAlertThreshold:        gn('c_rssiThreshold'),
    RssiAlertClearThreshold:   gn('c_rssiClear'),
    AlertCooldownSeconds:      gn('c_alertCooldown'),
    DiscordWebhookUrl:         gs('c_discord'),
    SlackWebhookUrl:           gs('c_slack'),
    SmtpHost:                  gs('c_smtpHost'),
    SmtpPort:                  gn('c_smtpPort'),
    SmtpTo:                    gs('c_smtpTo'),
    EnableThreatIntel:         gc('c_enableTI'),
    EnableIpReputation:        gc('c_ipRep'),
    EnableAutoCapture:         gc('c_autoCapture'),
    CaptureRetentionDays:      gn('c_captureRetention'),
    CaptureMaxDirectorySizeMb: gn('c_captureMaxSize'),
  };
  var otx=gs('c_otx'); if(otx&&otx!='***')payload.OtxApiKey=otx;
  var abuse=gs('c_abuse'); if(abuse&&abuse!='***')payload.AbuseIpDbApiKey=abuse;
  fetch('/api/config',{method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify(payload)
  }).then(r=>r.json()).then(function(resp){
    var st=ge('cfg-status');
    if(resp.ok){
      if(resp.warnings&&resp.warnings.length>0){
        st.className='cfg-status warn';
        st.textContent='{{saved_with_warnings}}: '+resp.warnings.join('; ');
      } else {
        st.className='cfg-status ok';
        st.textContent='\u2713 {{settings_saved}}';
      }
    } else {
      st.className='cfg-status err';
      st.textContent='{{error}}: '+(resp.error||'{{unknown}}');
    }
  }).catch(function(err){
    var st=ge('cfg-status');
    if(st){st.className='cfg-status err';st.textContent='{{request_failed}}: '+err;}
  });
}
function sv(id,val){var e=ge(id);if(e&&val!==undefined&&val!==null)e.value=val;}
function gn(id){var e=ge(id);return e?Number(e.value)||null:null;}
function gs(id){var e=ge(id);return e?e.value:'';}
function gc(id){var e=ge(id);return e?e.checked:false;}
function openApModal(ssid,bssid,rssi,grade,security,vendor,channel,phy,pmf,k11r,stationCount){
  var html='<table><tr><th>{{field}}</th><th>{{value}}</th></tr>'
    +'<tr><td>BSSID</td><td><code>'+enc(bssid||'')+'</code></td></tr>'
    +'<tr><td>SSID</td><td>'+enc(ssid||'')+'</td></tr>'
    +'<tr><td>{{signal}}</td><td>'+num(rssi)+' dBm — <b>'+enc(grade||'?')+'</b></td></tr>'
    +'<tr><td>{{encryption}}</td><td>'+enc(security||'')+'</td></tr>'
    +'<tr><td>{{vendor}}</td><td>'+enc(vendor||'')+'</td></tr>'
    +'<tr><td>{{channel_phy}}</td><td>'+enc(String(channel||''))+' / '+enc(phy||'')+'</td></tr>'
    +'<tr><td>PMF</td><td>'+(pmf?'<span style="color:var(--success)">✓</span>':'<span style="color:var(--error)">✗</span>')+'</td></tr>'
    +'<tr><td>802.11r</td><td>'+(k11r?'✓':'–')+'</td></tr>'
    +(stationCount>0?'<tr><td>{{devices}}</td><td>'+num(stationCount)+'</td></tr>':'')
    +'</table>';
  openModal(enc(ssid||bssid||'AP'),html);
}
function renderSsidChangePanel(alerts){
  var badge=ge('ssid-badge');var list=ge('ssid-change-list');
  if(badge)badge.textContent=alerts.length||'';
  if(!list)return;
  if(!alerts.length){list.innerHTML='<div class=\"sec-row muted\">{{no_ssid_changes}}</div>';return;}
  list.innerHTML=alerts.slice(0,10).map(function(a){
    var t=new Date(a.Time).toLocaleTimeString('{{locale}}');
    var ssids=(a.SeenSsids||[]).map(function(s){return'<code>'+enc(s)+'</code>';}).join(', ');
    return '<div class=\"sec-row ssid-change-row\">'
      +'<span class=\"sec-ts\">'+t+'</span>'
      +'<span class=\"sec-lbl\">'+num(a.ChangesPerMin)+'x/min</span>'
      +'<span class=\"sec-detail\"><code>'+enc(a.Bssid||'')+'</code> \u2192 '+ssids+'</span>'
      +'</div>';
  }).join('');
}
/* ── Inkrementaalinen DPI-tapahtuma SSE:stä ─────────────────── */
function injectDpiObservation(obs){
  // Lisää havainto client-side listaan (puskuri max 100 kpl)
  if(!window._dpiObs)window._dpiObs=[];
  // Päivitä jos sama nimi jo listalla
  var idx=window._dpiObs.findIndex(function(o){return o.Name===obs.Name;});
  if(idx>=0)window._dpiObs[idx]=obs;
  else window._dpiObs.unshift(obs);
  if(window._dpiObs.length>100)window._dpiObs.pop();

  // Blacklist-hälytys: kriittiset → toast
  if(obs.IsBlacklisted&&obs.BlacklistSeverity>=2){
    var sev=obs.BlacklistSeverity>=3?'{{critical_caps}}':'{{suspicious}}';
    showToast({Type:'['+sev+']',Message:obs.Name+(obs.BlacklistReason?' ('+obs.BlacklistReason+')':'')},'tevil');
  }
  // Päivitä DPI-paneeli ja kaaviot välittömästi
  renderTrafficPanel(window._dpiObs);
  updateAnalyticsCharts();
}

function renderTrafficPanel(traffic){
  var list=ge('dpi-list');if(!list)return;
  // Käytä myös client-side puskuria jos saatavilla
  var obs=traffic||window._dpiObs||[];
  if(!obs.length){
    list.innerHTML='<div class="sec-row muted">{{no_findings}}</div>';return;
  }
  list.innerHTML=obs.slice(0,25).map(function(t){
    var ts=new Date(t.LastSeen).toLocaleTimeString('{{locale}}');
    var kindCls=t.Kind==='DNS'?'dns':'sni';
    var svc=t.ServiceName?' <b>'+enc(t.ServiceName)+'</b>':'';
    var bl='';
    if(t.IsBlacklisted){
      var sevCls=t.BlacklistSeverity>=3?'et-conf-3':t.BlacklistSeverity>=2?'et-conf-2':'et-conf-1';
      var sevLbl=t.BlacklistSeverity>=3?'{{critical_caps}}':'{{suspicious}}';
      bl=' <span class="'+sevCls+'" title="'+enc(t.BlacklistReason||'')+'">['+sevLbl+']</span>';
    }
    return '<div class="sec-row'+(t.IsBlacklisted?' bl-row':'')+'">'+
      '<span class="sec-ts">'+ts+'</span>'+
      '<span class="sec-lbl '+kindCls+'">'+enc(t.Kind)+'</span>'+
      '<span class="sec-detail" title="'+enc(t.Name)+'">'+enc(t.Name)+svc+bl+'</span></div>';
  }).join('');
}

var retry=1000,sseOn=false,evt=null;
function setConn(s){
  ge('conn-dot').className='conn-dot '+s;
  ge('conn-label').textContent=s==='live'?'Live':s==='connecting'?'{{connecting}}':'{{disconnected}}';
}
function connect(){
  if(sseOn)return;
  sseOn=true;setConn('connecting');
  try{
    evt=new EventSource('/api/events');
    evt.onopen=function(){setConn('live');retry=1000;};
    evt.onmessage=function(e){
      try{
        var d=JSON.parse(e.data);
        // Kieli vaihdettiin toisessa ikkunassa tai asetustiedostossa
        if(d.Language&&d.Language!=='{{lang}}'){location.reload();return;}
        state=d;render(d);
        updateCoverage(d);
        if(d.BaselineDevices) renderDevices(d.BaselineDevices);
        if(d.RecentAlerts){alerts=d.RecentAlerts;renderAlerts(d.RecentAlerts.slice().reverse());}
        // Historia haetaan vasta, kun uusin tapahtuma vaihtuu
        var top=(d.RecentIncidents||[])[0],topId=top?top.Id:0;
        if(topId!==histLatest){histLatest=topId;loadHistory();}
        setConn('live');
      }catch(err){console.warn('SSE parse:',err);}
    };
    // Nimetty DPI-tapahtuma — tulee ilman snapshotia, vain DPI-paneeli päivittyy
    evt.addEventListener('dpi',function(e){
      try{injectDpiObservation(JSON.parse(e.data));}
      catch(err){console.warn('SSE dpi:',err);}
    });
    evt.onerror=function(){
      sseOn=false;setConn('offline');
      try{evt.close();}catch(e2){}
      retry=Math.min(retry*2,16000);
      setTimeout(connect,retry);
    };
  }catch(err){sseOn=false;setConn('offline');}
}

buildCharts();
render(state);
renderAlerts(alerts.slice().reverse());
if(location.protocol==='http:'||location.protocol==='https:')connect();
else{setConn('offline');ge('conn-label').textContent='{{static_file}}';}
// HTML:n onclick-käsittelijät näkevät vain globaalit funktiot
Object.assign(window,{undoBlock,setLanguage,runSpeedTest,toggleTheme,openSettings,closeSettings,saveSettings,openModal,closeModal,startPcap,scanDevice,trustDevice,renameDevice,loadHistory,resolveIncident,resolveAll});
})();
