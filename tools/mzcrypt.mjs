// Encrypt/decrypt files in the app's encrypted-sync format (PBKDF2-SHA256 + AES-256-GCM).
// The password is read from the MZ_PASS environment variable, never from arguments.
//   node mzcrypt.mjs dec <file.enc.json>            -> prints the decrypted JSON
//   node mzcrypt.mjs enc <in.json> <out.enc.json>   -> writes an encrypted file
import {readFileSync,writeFileSync} from 'node:fs';
const {subtle}=globalThis.crypto,pw=process.env.MZ_PASS;
if(!pw){console.error('MZ_PASS is not set');process.exit(2)}
const b64e=u=>Buffer.from(u).toString('base64'),b64d=s=>new Uint8Array(Buffer.from(s,'base64'));
async function key(salt,it){const k=await subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveKey']);
  return subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:it},k,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])}
const [,,cmd,a,b]=process.argv;
if(cmd==='dec'){const f=JSON.parse(readFileSync(a,'utf8'));if(f.kind!=='enc')throw new Error('not an encrypted file');
  const pt=await subtle.decrypt({name:'AES-GCM',iv:b64d(f.iv)},await key(b64d(f.salt),f.it),b64d(f.ct));process.stdout.write(new TextDecoder().decode(pt))}
else if(cmd==='enc'){const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12)),it=310000;
  const ct=await subtle.encrypt({name:'AES-GCM',iv},await key(salt,it),new TextEncoder().encode(readFileSync(a,'utf8')));
  writeFileSync(b,JSON.stringify({app:'mizaniyati',kind:'enc',v:1,kdf:'PBKDF2-SHA256',it,alg:'AES-256-GCM',salt:b64e(salt),iv:b64e(iv),ct:b64e(new Uint8Array(ct))}))}
else{console.error('usage: dec <file> | enc <in> <out>');process.exit(2)}
