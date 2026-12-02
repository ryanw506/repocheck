import { LIMITS } from './scanner.js';
import { readArchive } from './archive.js';
import { scanProject } from './engine.js';
import { fromFiles, fromDrop } from './intake.js';
const $ = id => document.getElementById(id);
let selected = [], sourceName = '', report = null, busy = false, filter = 'all', sourceNotes = [];
const fmt = bytes => bytes >= 1024**2 ? `${(bytes/1024**2).toFixed(1)} MiB` : `${(bytes/1024).toFixed(1)} KiB`;
const status = (message,error=false) => { $('status').textContent=message; $('status').classList.toggle('error',error); };
function setBusy(value) { busy=value; for(const id of ['folderButton','filesButton','zipButton','scanButton','clearButton','demoButton','respectIgnore','sizeLimit']) $(id).disabled=value; }
function clearSelection() {
  selected = [];
  sourceName = '';
  sourceNotes = [];
  report = null;
  $('results').hidden = true;
  $('projectBar').hidden = true;
  $('projectName').textContent = '';
  $('projectMeta').textContent = '';
  $('findings').replaceChildren();
  $('skippedList').replaceChildren();
  status('No project selected.');
}
function scrollToSection(element) {
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  element.scrollIntoView({ behavior: reducedMotion ? 'instant' : 'smooth', block: 'start' });
}
$('clearButton').onclick = clearSelection;
function node(tag,text,className) { const el=document.createElement(tag); if(text!==undefined) el.textContent=text; if(className) el.className=className; return el; }
function choose(files,name,notes=[]) {
  if(files.length>LIMITS.files) throw new Error('Too many files (10,000 maximum). Choose a smaller project or remove dependencies from the archive.');
  if (!files.length) throw new Error('No files found. Choose a non-empty folder or select files.');
  if (new Set(files.map(file => file.path)).size !== files.length) throw new Error('Duplicate file paths. Choose the containing folder to preserve the directory structure.');
  selected=files;sourceName=name;sourceNotes=notes;report=null;$('results').hidden=true;
  $('projectName').textContent=name;$('projectMeta').textContent=`${files.length.toLocaleString('en')} ${files.length === 1 ? 'file' : 'files'} · ${fmt(files.reduce((n,f)=>n+f.size,0))}`;
  $('projectBar').hidden=!files.length;status(files.length ? 'Project selected. Ready to scan.' : 'No files found.',!files.length);
}
$('folderButton').onclick=()=>$('folderInput').click();$('zipButton').onclick=()=>$('zipInput').click();
$('filesButton').onclick=()=>$('filesInput').click();
$('folderInput').onchange=e=>{ const files=[...e.target.files]; if(!files.length)return; clearSelection();try { const root=files[0]?.webkitRelativePath.split('/')[0]||'Project'; choose(fromFiles(files,true),root); } catch(e){status(e.message,true);} e.target.value=''; };
$('filesInput').onchange=e=>{ const files=[...e.target.files]; e.target.value=''; if(!files.length)return; if(files.length===1&&/\.zip$/i.test(files[0].name)){loadZip(files[0]);return;} clearSelection();try{choose(fromFiles(files),files.length===1?files[0].name:'Selected files');}catch(error){status(error.message,true);} };
async function loadZip(file) {
  if(busy)return;clearSelection();setBusy(true);status('Reading ZIP directory…');
  try {
    if(!/\.zip$/i.test(file.name)) throw new Error('Choose a ZIP file.');
    const { files, notes } = await readArchive(file, JSZip, file.size);
    choose(files, file.name, notes);
  } catch(e){status(`Could not read archive: ${e.message}`,true);} finally{setBusy(false);}
}
$('zipInput').onchange=e=>{const f=e.target.files[0];if(f)loadZip(f);e.target.value='';};
for(const type of ['dragenter','dragover']) $('dropzone').addEventListener(type,e=>{e.preventDefault();$('dropzone').classList.add('dragover');});
for(const type of ['dragleave','drop']) $('dropzone').addEventListener(type,e=>{e.preventDefault();$('dropzone').classList.remove('dragover');});
window.addEventListener('dragover', event => { if ([...event.dataTransfer.types].includes('Files')) event.preventDefault(); });
window.addEventListener('drop', event => {
  if (!$('dropzone').contains(event.target) && [...event.dataTransfer.types].includes('Files')) {
    event.preventDefault();
    if (!busy) status('Drop files inside the selection area, or use a selection button.', true);
  }
});
$('dropzone').addEventListener('drop',async e=>{
  if(busy)return;
  const files=[...e.dataTransfer.files], items=[...e.dataTransfer.items];
  if(files.length===1&&/\.zip$/i.test(files[0].name)){loadZip(files[0]);return;}
  clearSelection();setBusy(true);status('Reading selected files…');
  try{choose(await fromDrop(items,files),'Dropped files');}catch(error){status(`Could not read selection: ${error.message}`,true);}finally{setBusy(false);}
});
async function scan() {
  if (busy || !selected.length) return;
  setBusy(true);
  report = null;
  $('results').hidden = true;
  try {
    report = await scanProject(selected, {
      source: sourceName,
      respectIgnore: $('respectIgnore').checked,
      sizeWarningMiB: Number($('sizeLimit').value),
      notes: sourceNotes,
      onProgress: (current, total) => status(`Scanning… ${current} / ${total}`)
    });
    filter = 'all';
    render();
    status('Scan complete. No file content was uploaded.');
    scrollToSection($('results'));
  } catch (error) {
    status(`Scan stopped: ${error.message}`, true);
  } finally {
    setBusy(false);
  }
}
$('scanButton').onclick=scan;
function render() {
  $('results').hidden=false;const all=report.findings;
  $('resultTitle').textContent=all.length?`${all.length.toLocaleString('en')} ${all.length === 1 ? "finding" : "findings"} to review`:'No findings detected';
  $('resultSubtitle').textContent=`${report.source} · Selected files only, not Git history`;
  $('assessment').className = `assessment ${report.assessment.state}`;
  $('assessmentTitle').textContent = report.assessment.title;
  $('assessmentReasons').replaceChildren(...report.assessment.reasons.map(reason => node('li', reason)));
  $('assessmentScope').textContent = report.assessment.scope;
  $('stats').replaceChildren();
  for(const [value,label] of [[report.scanned,'Files checked'],[report.textScanned,'Text files scanned'],[all.filter(f=>f.severity==='high').length,'High priority'],[report.ignored,'Files excluded']]){const box=node('div',undefined,'stat');box.title=label==='Files checked'?'Name and size checks; content checks are counted separately.':label==='Text files scanned'?'Content read and scanned for supported credential patterns.':label;box.append(node('strong',value.toLocaleString('en')),node('span',label));$('stats').append(box);}
  for(const b of $('filters').querySelectorAll('button')){const active=b.dataset.filter===filter;b.classList.toggle('active',active);b.setAttribute('aria-pressed',String(active));}
  $('findings').replaceChildren();const list=all.filter(f=>filter==='all'||f.severity===filter);
  if(!list.length){const el=node('div',undefined,'empty');el.append(node('b',all.length?'No findings in this category':'No findings detected'),node('p','See scan coverage below. This is not a guarantee that publishing is safe.'));$('findings').append(el);}
  const labels={high:'High',warning:'Warning',info:'Note'};
  for(const f of list){const el=node('article',undefined,'finding');const top=node('div',undefined,'finding-top');top.append(node('span',labels[f.severity],`severity ${f.severity}`),node('h3',f.title));el.append(top,node('code',f.path+(f.line?` : ${f.line}`:'')),node('p',f.reason),node('p',`Suggestion: ${f.fix}`,'fix'));$('findings').append(el);}
  const incomplete=report.skipped.filter(file=>file.incomplete!==false).length;
  const binaries=report.skipped.filter(file=>file.incomplete===false).length;
  $('coverageSummary').textContent = `Scan coverage · ${binaries} binary/media · ${incomplete} incomplete${report.notices.length ? ' · notices' : ''}`;
  $('coverageText').textContent=`Scanned ${report.textScanned} text files (UTF-8 or BOM-marked UTF-16). Excluded ${report.ignored} files via ignore rules or .git. ${report.limitations.join(' ')} ${report.notices.join(' ')}`;
  $('skippedList').replaceChildren();for(const f of report.skipped.slice(0,100))$('skippedList').append(node('li',`${f.path} — ${f.reason}`));if(report.skipped.length>100)$('skippedList').append(node('li',`${report.skipped.length-100} more files; export the report for the complete list.`));
}
$('filters').onclick=e=>{const b=e.target.closest('button[data-filter]');if(b&&report){filter=b.dataset.filter;render();}};
$('exportButton').onclick=()=>{if(!report)return;const url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json'}));const a=node('a');a.href=url;a.download='repocheck-report.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);};
$('aboutButton').onclick=()=>{ $('method').open=true; scrollToSection($('method')); };
$('demoButton').onclick=()=>{
  const samples=[['.gitignore','node_modules/\n.env.local\n'],['README.md','# Example project\n'],['src/config.js',`const password = "${'demo-secret-'.repeat(2)}";\nconst root = "C:\\Users\\Developer\\project";`],['keys/dev.pem','-----BEGIN '+'PRIVATE KEY-----\nDEMO ONLY\n'],['.env','API_KEY=replace_me\n'],['.env.local','IGNORED=demo'],['node_modules/demo/index.js','module.exports = {}'],['debug.log','Demo startup log']];
  const files=samples.map(([path,text])=>{const blob=new Blob([text]);return {path,size:blob.size,read:()=>blob.arrayBuffer()};});files.push({path:'assets/sample-video.mp4',size:12*1024**2,read:async()=>new ArrayBuffer(0)});
  choose(files,'Demo project — synthetic files');scan();
};
for(const id of ['respectIgnore','sizeLimit']) $(id).onchange=()=>{if(report){report=null;$('results').hidden=true;status('Settings changed. Run the scan again to update results.');}};
