'use strict';
// Only an authenticated snapshot goes into the hosting artifact. No dependencies.
const fs = require('node:fs');
const crypto = require('node:crypto');
const path = require('node:path');
const {execFileSync} = require('node:child_process');
const assert = require('node:assert/strict');
const git = (...args) => execFileSync('git',args,{cwd:__dirname, maxBuffer:1048576}).toString().trim();
const digest = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const root = path.join(__dirname,'release');
const file = (name,limit) => {
  const info = fs.lstatSync(name);
  assert(info.isFile() && info.nlink === 1 && info.size > 0 && info.size <= limit, 'Unexpected file');
  return fs.readFileSync(name);
};
const publicKey = file(path.join(__dirname,'publisher.spki'),4096);
assert.equal(digest(publicKey),'ead5f03c3406e5e6911327e757bfdb46af71f826ff8d676c57139ab2e7f70932','Unrecognized publisher');
const key = crypto.createPublicKey({key:publicKey,type:'spki',format:'der'});
function validate(bytes, sig) {
  assert.equal(sig.length,384);
  assert(crypto.verify('sha256', bytes, {key,padding:crypto.constants.RSA_PKCS1_PADDING}, sig),'Invalid version signature');
  const m = JSON.parse(bytes);
  assert.equal(m.project,'starry-2027-preview');
  assert.equal(m.channel,'V007-pages');
  assert.equal(m.url,'https://yshu061803-eng.github.io/starry-2027-preview/');
  assert(Number.isSafeInteger(m.version) && m.version>0);
  return {version:m.version, checksum:digest(bytes), files:m.files};
}
const current = validate(file(path.join(root,'manifest.json'),65536),file(path.join(root,'signature.bin'),384));
assert(!fs.lstatSync(root).isSymbolicLink());
assert.deepEqual(fs.readdirSync(root).sort(),['manifest.json','signature.bin','web']);
const input=path.join(root,'web');
const names=Object.keys(current.files).sort();
const oldEntry='clock-3JCSPGBE.js';
const keepPrevious=current.version>=4;
const scripts=names.filter(n=>/^clock-[A-Z0-9]{8}\.js$/.test(n));
assert(names.includes('index.html') && scripts.length===(keepPrevious?2:1));
assert.equal(names.length,current.version===1?20:keepPrevious?22:21);
if(keepPrevious)assert.equal(current.files[oldEntry],'408be85adaaf92785a19bf380bea27a6964e85bb9e877cee189055f8c6f04cca');
if(current.version>=2)assert(names.includes('check.html'));
assert.equal(names.filter(n=>n.endsWith('.glb')).length,3);
for(const dir of [input,path.join(input,'assets')]) assert(fs.lstatSync(dir).isDirectory());
const files=fs.readdirSync(input).flatMap(n=>n==='assets'?fs.readdirSync(path.join(input,n)).map(a=>'assets/'+a):[n]);
assert.deepEqual(files.sort(),names);
const served = new Map();
let limit = 128*1024*1024;
for (const n of names) {
  assert(/^(?:index\.html|check\.html|clock-[A-Z0-9]{8}\.js|assets\/[a-z0-9-]+-[A-Z0-9]{8}\.(?:webp|png|glb))$/.test(n));
  const data=file(path.join(input,n),Math.min(limit,64*1024*1024));
  assert.equal(digest(data),current.files[n],'Modified file '+n);
  limit-=data.length;
  served.set(n,data);
}
if(keepPrevious){
  const start=scripts.find(n=>n!==oldEntry);
  assert(!!start && served.get('index.html').includes('src="./'+start+'"'));
  assert(!served.get('index.html').includes(oldEntry));
}
// Anchor the history at the original signed version. A rerun of an older
// workflow cannot republish a previously active version over a later one.
if (process.env.GITHUB_ACTIONS==='true') {
  assert.equal(process.env.GITHUB_REPOSITORY,'yshu061803-eng/starry-2027-preview');
  assert.equal(process.env.GITHUB_REF,'refs/heads/main');
  assert.equal(git('rev-parse','refs/remotes/origin/main'),process.env.GITHUB_SHA,'Stale release');
}
assert.equal(git('rev-parse','--is-shallow-repository'),'false');
let latest = {version:1,checksum:'2cd3b47b9e5b29c7ba5939cfdfafff92d802bef01ccc532c2d8275c3bd6b39d0'};
function advance(next) {
  assert(next.version>latest.version || (next.version===latest.version && next.checksum===latest.checksum),
         'Rollback or conflicting version');
  latest=next;
}
const history=git('rev-list','--first-parent','--reverse','HEAD','--','release/manifest.json');
for (const id of history.split('\n').filter(Boolean)) {
  const read=n=>execFileSync('git',['show',id+':release/'+n],{cwd:__dirname,maxBuffer:65536});
  // An invalid commit cannot deploy and must not prevent a subsequent repair.
  let signed;
  try { signed=validate(read('manifest.json'),read('signature.bin')); } catch { continue; }
  if(signed.version>latest.version)latest=signed;
}
advance(current);
if (process.argv.includes('--stage')) {
  const out=path.join(__dirname,'_site');
  fs.mkdirSync(out);
  fs.mkdirSync(path.join(out,'assets'));
  for(const [n,data] of served) fs.writeFileSync(path.join(out,n),data,{flag:'wx'});
}
console.log('Verified signed version '+current.version+', '+served.size+' public files.');
