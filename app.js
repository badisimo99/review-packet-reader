'use strict';
const $ = id => document.getElementById(id);
const utf8 = new TextDecoder('utf-8', { fatal: true });
const MAGIC = new TextEncoder().encode('RPACKV01');
const LIMIT = 72 * 1024 * 1024;
const hex = bytes => Array.from(bytes, ch => ch.toString(16).padStart(2, '0')).join('');
const sha = async bytes => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
function requireValid(condition) { if (!condition) throw new Error('Invalid package'); }
function safePath(name) { return typeof name === 'string' && name.length <= 1000 && !/[\\\x00-\x1f\x7f]/.test(name) && name.split('/').every(s => s && s !== '.' && s !== '..'); }
function checkedSlice(bytes, start, end) { requireValid(Number.isSafeInteger(start) && Number.isSafeInteger(end) && start >= 0 && end >= start && end <= bytes.length); return bytes.subarray(start, end); }
async function parseVerifiedZip(inner) {
  const prefix = new DataView(inner.buffer, inner.byteOffset, inner.byteLength).getUint32(0);
  requireValid(prefix > 0 && prefix <= 2 * 1024 * 1024);
  const manifest = JSON.parse(utf8.decode(checkedSlice(inner, 4, 4 + prefix)));
  const zip = checkedSlice(inner, 4 + prefix, inner.length);
  requireValid(manifest.version === 1 && /^[a-f0-9]{40,64}$/.test(manifest.commit) && Array.isArray(manifest.files) && manifest.files.length > 0 && manifest.files.length <= 4096);
  requireValid(manifest.zip_sha256 === await sha(zip));
  const view = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
  const u16 = at => view.getUint16(at, true), u32 = at => view.getUint32(at, true);
  const eocd = zip.length - 22;
  requireValid(eocd > 0 && u32(eocd) === 0x06054b50 && u16(eocd + 4) === 0 && u16(eocd + 6) === 0 && u16(eocd + 8) === manifest.files.length && u16(eocd + 10) === manifest.files.length && u16(eocd + 20) === 0);
  const centralStart = u32(eocd + 16);
  requireValid(centralStart + u32(eocd + 12) === eocd);
  let central = centralStart, local = 0;
  const files = new Map();
  for (const expected of manifest.files) {
    requireValid(u32(central) === 0x02014b50 && u32(local) === 0x04034b50 && u32(central + 42) === local);
    const flags = u16(central + 8), size = u32(central + 24), nameLen = u16(central + 28);
    const name = utf8.decode(checkedSlice(zip, central + 46, central + 46 + nameLen));
    requireValid(safePath(name) && !files.has(name) && name === expected.path && size === expected.size && size === u32(central + 20) && u16(central + 10) === 0 && !(flags & ~0x800));
    requireValid(u16(local + 6) === flags && u16(local + 8) === 0 && u32(local + 22) === size && u32(local + 18) === size && u16(local + 26) === nameLen && u32(local + 14) === u32(central + 16));
    requireValid(utf8.decode(checkedSlice(zip, local + 30, local + 30 + nameLen)) === name);
    const start = local + 30 + nameLen + u16(local + 28); const data = checkedSlice(zip, start, start + size);
    requireValid(await sha(data) === expected.sha256);
    files.set(name, { data, hash: expected.sha256 });
    central += 46 + nameLen + u16(central + 30) + u16(central + 32); local = start + size;
  }
  requireValid(local === centralStart && central === eocd);
  return { files, zip, commit: manifest.commit };
}
let packet;
function clear() {
  if (packet) packet.zip.fill(0); packet = null;
  $('tree').replaceChildren(); $('filename').textContent = ''; $('preview').textContent = ''; $('info').textContent = ''; $('search').value = '';
  $('workspace').hidden = true; $('controls').hidden = true;
}
function display(name, button) {
  const entry = packet.files.get(name); $('filename').textContent = name; $('info').textContent = `${entry.data.length.toLocaleString()} bytes · SHA-256 ${entry.hash}`;
  let content = 'Binary file · 二进制文件。 Download the ZIP to open it locally.';
  if (entry.data.length <= 1024 * 1024 && !entry.data.includes(0)) { try { content = utf8.decode(entry.data); } catch {} }
  else if (entry.data.length > 1024 * 1024) content = 'Large file · 大文件。 Download the ZIP to open it locally.';
  $('preview').textContent = content; $('tree').querySelector('[aria-current]')?.removeAttribute('aria-current'); button.setAttribute('aria-current','true');
}
function list() {
  const term = $('search').value.toLowerCase(); $('tree').replaceChildren();
  for (const name of packet.files.keys()) { if (!name.toLowerCase().includes(term)) continue;
    const li = document.createElement('li'), button = document.createElement('button'); button.type = 'button'; button.textContent = name; button.onclick = () => display(name, button); li.append(button); $('tree').append(li); }
}
async function init() {
  let encoded = location.hash.slice(1); const id = new URLSearchParams(location.search).get('p');
  history.replaceState(null, '', location.pathname + location.search);
  if (!encoded || !id) { $('status').textContent='A complete private review link is required. 请使用完整的私密审阅链接。'; return; }
  let plain;
  try {
    requireValid(/^[a-f0-9]{32}$/.test(id) && /^[A-Za-z0-9_-]{43}$/.test(encoded));
    const raw = Uint8Array.from(atob(encoded.replace(/-/g,'+').replace(/_/g,'/')+'='), c => c.charCodeAt(0)); encoded='';
    const key = await crypto.subtle.importKey('raw', raw, {name:'AES-GCM'}, false, ['decrypt']); raw.fill(0);
    const response = await fetch(`capsules/${id}.bin`,{credentials:'omit',cache:'no-store',referrerPolicy:'no-referrer'});
    requireValid(response.ok && (!response.headers.has('content-length') || Number(response.headers.get('content-length')) <= LIMIT));
    const cipher = new Uint8Array(await response.arrayBuffer());
    requireValid(cipher.length > 36 && cipher.length <= LIMIT && MAGIC.every((v,i) => cipher[i] === v));
    plain = new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:cipher.subarray(8,20),additionalData:MAGIC,tagLength:128},key,cipher.subarray(20)));
    packet = await parseVerifiedZip(plain);
    $('status').textContent=`Verified · 已验证 ${packet.files.size} files · ${packet.commit}`; $('workspace').hidden=false; $('controls').hidden=false;
    $('filename').textContent='Select a file · 选择文件'; list(); $('search').oninput=list;
  } catch { if (plain) plain.fill(0); clear(); $('status').textContent='Unable to verify or open this package. 无法验证或打开此文件包。'; }
}
$('close').onclick=()=>{clear();$('status').textContent='Locked. 已锁定。';};
$('download').onclick=()=>{if (!packet) return;const url=URL.createObjectURL(new Blob([packet.zip],{type:'application/zip'}));const a=document.createElement('a');a.href=url;a.download=`source-${packet.commit.slice(0,12)}.zip`;a.click();setTimeout(()=>URL.revokeObjectURL(url),1500);};
window.addEventListener('pagehide',clear); init();
