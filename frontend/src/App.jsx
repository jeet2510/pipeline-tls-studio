import {useState,useEffect} from 'react'
import {BarChart,Bar,XAxis,YAxis,Tooltip,ResponsiveContainer,PieChart,Pie,Cell} from 'recharts'
import {ShieldCheck,Lock,Activity,BookOpen,Download} from 'lucide-react'

const D={CA:'Certificate Authority: the office that issues and stamps ID badges.',mTLS:'Mutual TLS: both sides show an ID badge, not just the server.',SAN:'Subject Alternative Name: the hostnames/IPs a certificate is valid for.','PKCS#8':'A standard container format for private keys that Logstash requires.','Cipher Suite':'The agreed set of encryption algorithms for the session.',tcpdump:'A tool that records network packets, like a camera pointed at the road.',Ciphertext:'Scrambled data. Cleartext is the readable original.',Cleartext:'Readable data anyone on the wire can see.'}
const T=({k})=><span className="term" tabIndex={0} data-d={D[k]}>{k}</span>
const tabs=[['Overview',BookOpen],['Chain Studio',ShieldCheck],['Wire Simulator',Lock],['Telemetry Lab',Activity]]
const hex=s=>{let h=7;return [...s].map(c=>{h=(h*31+c.charCodeAt(0))&255;return h.toString(16).padStart(2,'0')}).join('')}

function Overview(){return <div className="space-y-4 max-w-3xl">
<h2 className="font-serif text-3xl font-bold">Securing Logstash traffic with your own CA</h2>
<p>Objective: create a <T k="CA"/>, issue server and client certificates with OpenSSL, enforce <T k="mTLS"/> on the Logstash Beats input, prove it with <T k="tcpdump"/>, and record everything in <code>certificate-chain.md</code>.</p>
<div className="grid sm:grid-cols-2 gap-3">
{[['TLS','Sealing your log shipment in an armored truck so nobody on the road can read it.'],['mTLS','The depot also checks the driver\'s ID badge before opening the gate.'],['Self-signed CA','Your own badge office. Trusted only because you chose to trust it.'],['tcpdump','A roadside camera: with TLS it only sees sealed trucks.']].map(([a,b])=><div key={a} className="border border-steel/30 p-3 bg-white"><b>{a}</b><p className="text-sm">{b}</p></div>)}</div>
<h3 className="font-serif text-xl font-bold">Why certificate-chain.md?</h3>
<ul className="list-disc ml-5 text-sm"><li><b>Trust audit:</b> who issued what, and does it verify against the CA?</li><li><b>SAN/IP matching:</b> the name Beats dials must be in the <T k="SAN"/>.</li><li><b>Expiry tracking:</b> expired certs are rejected at handshake.</li><li><b>Key protection:</b> records permissions (600) on every private key.</li></ul>
<h3 className="font-serif text-xl font-bold">Logstash input</h3>
<pre>{`input { beats { port => 5044
  ssl_enabled => true
  ssl_certificate => "/etc/logstash/certs/logstash.crt"
  ssl_key => "/etc/logstash/certs/logstash.pkcs8.key"   # PKCS#8
  ssl_certificate_authorities => ["/etc/logstash/certs/ca.crt"]
  ssl_client_authentication => "required" } }`}</pre></div>}

const STEPS=[['Create CA','openssl genrsa -out ca.key 4096\nopenssl req -x509 -new -key ca.key -sha256 -days 3650 -subj "/CN=NFSU Lab Root CA/O=NFSU/C=IN" -out ca.crt'],
['Server cert','openssl genrsa -out logstash.key 2048\nopenssl req -new -key logstash.key -subj "/CN=logstash.lab.local" -out logstash.csr\nopenssl x509 -req -in logstash.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 -extfile <(printf "subjectAltName=DNS:logstash.lab.local,IP:127.0.0.1\\nextendedKeyUsage=serverAuth") -out logstash.crt\nopenssl pkcs8 -topk8 -nocrypt -in logstash.key -out logstash.pkcs8.key'],
['Client cert','openssl genrsa -out beat-client.key 2048\nopenssl req -new -key beat-client.key -subj "/CN=beat-client" -out beat-client.csr\nopenssl x509 -req -in beat-client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 -extfile <(printf "extendedKeyUsage=clientAuth") -out beat-client.crt'],
['Lock down & verify','chmod 600 *.key\nopenssl verify -CAfile ca.crt logstash.crt beat-client.crt']]
function Studio(){const[ch,setCh]=useState([]);const[sel,setSel]=useState(0);const[md,setMd]=useState('');const[s,setS]=useState(0)
useEffect(()=>{fetch('/api/chain').then(r=>r.json()).then(setCh);fetch('/api/certificate-chain.md').then(r=>r.text()).then(setMd)},[])
const c=ch[sel];return <div className="grid lg:grid-cols-2 gap-6">
<div><div className="flex gap-2 mb-2 flex-wrap">{STEPS.map((x,i)=><button key={i} onClick={()=>setS(i)} className={`px-3 py-1 border ${s===i?'bg-steel text-white':'bg-white'}`}>{i+1}. {x[0]}</button>)}</div><pre>{STEPS[s][1]}</pre>
<h3 className="font-serif font-bold mt-4">Certificate tree</h3>
<div className="space-y-1 mt-2">{ch.map((x,i)=><button key={x.id} onClick={()=>setSel(i)} style={{marginLeft:i?32:0}} className={`block border-l-4 px-3 py-1 text-left ${sel===i?'border-brass bg-white':'border-steel'}`}>{x.name}<span className="text-xs block">{x.files.join(' + ')}</span></button>)}</div>
{c&&<dl className="mt-3 text-sm bg-white p-3 border">{[['Subject',c.subject],['Issuer',c.issuer],['SAN',c.san],['EKU',c.eku],['Validity',c.valid],['Permissions',c.perm]].map(([a,b])=><div key={a} className="flex gap-2"><dt className="w-24 font-semibold">{a}</dt><dd>{b}</dd></div>)}</dl>}</div>
<div><div className="flex justify-between items-center mb-2"><h3 className="font-serif font-bold">certificate-chain.md</h3><a className="flex gap-1 items-center text-steel underline" href="/api/certificate-chain.md" download="certificate-chain.md"><Download size={16}/>Download</a></div><pre className="whitespace-pre-wrap">{md}</pre></div></div>}

const PRE=['Failed password for root from 10.0.0.5 port 22','GET /admin HTTP/1.1 200 512','cpu_usage=93 host=web-01']
const SCN=[['ok','Valid certificates'],['nocert','Missing client certificate'],['expired','Expired certificate'],['untrusted','Untrusted CA']]
function Sim(){const[msg,setMsg]=useState(PRE[0]);const[mode,setMode]=useState('mtls');const[sc,setSc]=useState('ok')
const bad=mode==='mtls'&&sc!=='ok';const err={nocert:'alert: bad certificate (client sent no certificate)',expired:'alert: certificate expired',untrusted:'alert: unknown ca'}[sc]
const hx=hex(msg+mode).repeat(3).slice(0,96).match(/../g).join(' ')
return <div className="grid lg:grid-cols-2 gap-6"><div className="space-y-3">
<input aria-label="Log message" className="w-full border p-2" value={msg} onChange={e=>setMsg(e.target.value)}/>
<div className="flex gap-2 flex-wrap">{PRE.map(p=><button key={p} className="text-xs border px-2 py-1 bg-white" onClick={()=>setMsg(p)}>{p.slice(0,22)}…</button>)}</div>
<div className="flex gap-2 flex-wrap">{[['plain','Plaintext'],['tls','One-way TLS'],['mtls','mTLS']].map(([k,l])=><button key={k} onClick={()=>setMode(k)} className={`px-3 py-1 border ${mode===k?'bg-steel text-white':'bg-white'}`}>{l}</button>)}</div>
{mode==='mtls'&&<select aria-label="Scenario" className="border p-2 bg-white" value={sc} onChange={e=>setSc(e.target.value)}>{SCN.map(([k,l])=><option key={k} value={k}>{l}</option>)}</select>}
<p className="text-sm">{mode==='plain'?'No encryption: anyone running tcpdump reads your log (Cleartext).':mode==='tls'?'The server proves its identity and traffic is encrypted, but any machine can connect because Logstash does not ask for a client certificate (ssl_client_authentication => none). Fix: set it to "required".':bad?'Logstash refuses the handshake, so no event is ever delivered.':'Both certificates verify. Traffic is Ciphertext and Logstash decodes the clean event.'}</p></div>
<div><b>$ sudo tcpdump -i lo -A -nn port 5044</b>
<pre className="mt-1">{mode==='plain'?`IP 127.0.0.1.51322 > 127.0.0.1.5044: Flags [P.], length ${msg.length}\n${msg}`:bad?`TLSv1.3 Client Hello\nTLSv1.3 Server Hello\n${err}\nTCP Flags [R.]  (connection closed)`:`TLSv1.3 Handshake: ClientHello, ServerHello${mode==='mtls'?', CertificateRequest, Certificate (client)':''}\nTLSv1.3 Application Data (length ${msg.length+29})\n0x0000: ${hx}\n  ...z.k.Q..%.9.   <- unreadable ciphertext`}</pre>
<b className="block mt-3">Logstash output</b><pre>{!bad?`{ "message": ${JSON.stringify(msg)}, "tags": [${mode==='mtls'?'"mtls_verified"':''}] }`:'(no event received)'}</pre></div></div>}

const parseCsv=t=>{const[h,...r]=t.trim().split('\n');const k=h.split(',');return r.map(l=>Object.fromEntries(l.split(',').map((v,i)=>[k[i],v])))}
function Lab(){const[n,setN]=useState(50000);const[rr,setRr]=useState(0.06);const[d,setD]=useState(null)
useEffect(()=>{fetch(`/api/telemetry?n=${n}&reject_rate=${rr}`).then(r=>r.json()).then(setD)},[n,rr])
const up=async e=>{const rows=parseCsv(await e.target.files[0].text());const bins=Array(12).fill(0);let a=0,p=0,t=0
rows.forEach(r=>{bins[Math.min(11,Math.floor(r.handshake_ms/15))]++;if(r.status==='accepted')a++;p+=+r.bytes_plain||0;t+=+r.bytes_tls||0})
setD({rows:rows.length,histogram:bins.map((c,i)=>({bucket:`${i*15}-${i*15+15}ms`,count:c})),accepted:a,rejected:rows.length-a,bytes:[{mode:'Plaintext',bytes:p},{mode:'TLS',bytes:t}]})}
if(!d)return <p>Loading…</p>;const ov=((d.bytes[1].bytes/d.bytes[0].bytes-1)*100).toFixed(1)
return <div className="space-y-4"><div className="flex gap-4 flex-wrap items-center text-sm">
<label>Rows <select className="border p-1" value={n} onChange={e=>setN(+e.target.value)}>{[40000,50000,100000].map(v=><option key={v}>{v}</option>)}</select></label>
<label>Rejection rate <select className="border p-1" value={rr} onChange={e=>setRr(+e.target.value)}>{[0.02,0.06,0.15].map(v=><option key={v}>{v}</option>)}</select></label>
<label>Upload CSV (handshake_ms,status,bytes_plain,bytes_tls) <input type="file" accept=".csv" onChange={up}/></label></div>
<div className="grid lg:grid-cols-3 gap-4">
<div className="bg-white p-3 border"><b>Handshake latency</b><ResponsiveContainer height={200}><BarChart data={d.histogram}><XAxis dataKey="bucket" fontSize={9}/><YAxis fontSize={10}/><Tooltip/><Bar dataKey="count" fill="#2f5d73"/></BarChart></ResponsiveContainer></div>
<div className="bg-white p-3 border"><b>Accepted vs rejected</b><ResponsiveContainer height={200}><PieChart><Pie data={[{n:'Accepted',v:d.accepted},{n:'Rejected',v:d.rejected}]} dataKey="v" nameKey="n" label><Cell fill="#1f6f4a"/><Cell fill="#b3261e"/></Pie><Tooltip/></PieChart></ResponsiveContainer></div>
<div className="bg-white p-3 border"><b>Wire bytes</b><ResponsiveContainer height={200}><BarChart data={d.bytes}><XAxis dataKey="mode"/><YAxis fontSize={10}/><Tooltip/><Bar dataKey="bytes" fill="#a8812c"/></BarChart></ResponsiveContainer></div></div>
<p className="text-sm max-w-3xl">Takeaway: across {d.rows.toLocaleString()} connections, most handshakes finish within about 45 ms, {(100*d.rejected/d.rows).toFixed(1)}% were rejected (a spike in rejections can signal expired certs or an unknown device), and TLS adds only about {ov}% bytes on the wire.</p></div>}

export default function App(){const[t,setT]=useState(0);const V=[Overview,Studio,Sim,Lab][t]
return <div><header className="bg-ink text-paper px-6 py-4"><h1 className="font-serif text-2xl font-bold">TLS Setup for Logstash: Generating a CA and Encrypting Pipeline Traffic</h1>
<p className="text-sm">NFSU, Gandhinagar | MTAI26-PC-104L: Fundamentals of Data Science for Cybersecurity Laboratory</p>
<p className="text-sm">Jeet Pandya &amp; Haard Mehta | <a className="underline" href="https://www.elastic.co/docs/reference/logstash/secure-connection">Elastic: Secure Logstash Connections</a></p></header>
<nav className="flex gap-1 px-6 pt-4 flex-wrap">{tabs.map(([l,I],i)=><button key={l} onClick={()=>setT(i)} className={`flex gap-1 items-center px-3 py-2 border ${t===i?'bg-brass text-white':'bg-white'}`}><I size={16}/>{l}</button>)}</nav>
<main className="p-6"><V/></main></div>}
