// Coinrizon cron tick: solves the free host's JS cookie challenge the way a browser does,
// then calls the tg cron endpoint. Key comes from the CRON_KEY secret, never from the repo.
const KEY = process.env.CRON_KEY || '';
const BASE = 'https://coinrizon.unaux.com/api.php?action=cron.tg&key=' + encodeURIComponent(KEY);
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const SBOX=(function(){const h='637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b27509832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cfd0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdbe0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9ee1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16';const a=[];for(let i=0;i<256;i++)a.push(parseInt(h.substr(i*2,2),16));return a})();
const INV=(function(){const a=new Array(256);for(let i=0;i<256;i++)a[SBOX[i]]=i;return a})();
function xtime(a){return ((a<<1)^(a&0x80?0x1b:0))&0xff}
function mul(a,b){let r=0;while(b){if(b&1)r^=a;a=xtime(a);b>>=1}return r}
function expandKey(key){
  const w=[];const nk=4,nr=10;
  for(let i=0;i<nk;i++)w[i]=[key[4*i],key[4*i+1],key[4*i+2],key[4*i+3]];
  let rcon=1;
  for(let i=nk;i<4*(nr+1);i++){
    let t=w[i-1].slice();
    if(i%nk===0){t=[SBOX[t[1]]^rcon,SBOX[t[2]],SBOX[t[3]],SBOX[t[0]]];rcon=xtime(rcon)}
    w[i]=[w[i-nk][0]^t[0],w[i-nk][1]^t[1],w[i-nk][2]^t[2],w[i-nk][3]^t[3]];
  }
  return w;
}
function decBlock(w,block){
  const nr=10;
  let s=[block[0],block[1],block[2],block[3],block[4],block[5],block[6],block[7],
         block[8],block[9],block[10],block[11],block[12],block[13],block[14],block[15]];
  const addR=(round)=>{for(let c=0;c<4;c++)for(let r=0;r<4;r++)s[4*c+r]^=w[round*4+c][r]};
  addR(nr);
  for(let round=nr-1;round>=0;round--){
    // inv shift rows
    for(let r=1;r<4;r++){
      const row=[s[r],s[4+r],s[8+r],s[12+r]];
      for(let c=0;c<4;c++)s[4*((c+r)%4)+r]=row[c];
    }
    for(let i=0;i<16;i++)s[i]=INV[s[i]];
    addR(round);
    if(round>0){
      for(let c=0;c<4;c++){
        const a=[s[4*c],s[4*c+1],s[4*c+2],s[4*c+3]];
        s[4*c]  =mul(a[0],14)^mul(a[1],11)^mul(a[2],13)^mul(a[3],9);
        s[4*c+1]=mul(a[0],9) ^mul(a[1],14)^mul(a[2],11)^mul(a[3],13);
        s[4*c+2]=mul(a[0],13)^mul(a[1],9) ^mul(a[2],14)^mul(a[3],11);
        s[4*c+3]=mul(a[0],11)^mul(a[1],13)^mul(a[2],9) ^mul(a[3],14);
      }
    }
  }
  return s;
}
function cbcDecrypt(key,iv,ct){
  const w=expandKey(key);const out=[];
  let prev=iv.slice();
  for(let off=0;off<ct.length;off+=16){
    const blk=ct.slice(off,off+16);
    const dec=decBlock(w,blk);
    for(let i=0;i<16;i++)out.push(dec[i]^prev[i]);
    prev=blk;
  }
  return out;
}


function hexToBytes(h){const a=[];for(let i=0;i<h.length;i+=2)a.push(parseInt(h.substr(i,2),16));return a}
function bytesToHex(b){return b.map(x=>x.toString(16).padStart(2,'0')).join('')}
const CHAL=/toNumbers\("([0-9a-f]+)"\),b=toNumbers\("([0-9a-f]+)"\),c=toNumbers\("([0-9a-f]+)"\)/;

async function tick(){
  if(!KEY) throw new Error('CRON_KEY secret is not set');
  for(let attempt=1; attempt<=3; attempt++){
    const r = await fetch(BASE, {headers:{'user-agent':UA,'accept':'application/json'}});
    const text = await r.text();
    if(text.trim().startsWith('{')) return {attempt, status:r.status, body:text};
    const m = text.match(CHAL);
    if(!m) return {attempt, status:r.status, body:'', error:'no challenge params', head:text.slice(0,120)};
    const cookie = bytesToHex(cbcDecrypt(hexToBytes(m[1]), hexToBytes(m[2]), hexToBytes(m[3])));
    const r2 = await fetch(BASE, {headers:{'user-agent':UA,'cookie':'__test='+cookie,'accept':'application/json'}});
    const t2 = await r2.text();
    if(t2.trim().startsWith('{')) return {attempt, status:r2.status, body:t2};
  }
  return {body:'', error:'still challenged after 3 attempts'};
}

const out = await tick();
console.log(new Date().toISOString(), JSON.stringify(out).slice(0,600));
if(!out.body) process.exit(1);
try { const j = JSON.parse(out.body); if(!j.ok) process.exit(1); } catch(e){ process.exit(1); }
