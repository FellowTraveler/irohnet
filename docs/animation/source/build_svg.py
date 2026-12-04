from pathlib import Path
from html import escape as esc
import json, math
OUT=Path(__file__).resolve().parent.parent; W,H=1440,810
C='#74edf0'; G='#f4b978'; R='#ff8288'; T='#eef8fa'; M='#9aafbe'; D='#597185'; B='#0a1521'; BG='#07111b'; L='#264052'
SCENES=[
 ('01','The private mesh','Your network. Your keys. Your rules.',9,'A private, administrator-governed IPv4 mesh VPN for macOS and Linux. EasyTier provides virtual interfaces and routing; iroh provides endpoint-key-addressed QUIC transport. The signed bundle is the authority, not a relay or a central server.'),
 ('02','Architecture','Three planes. One trust boundary at every peer.',13,'The offline administrator signs a policy bundle. Every enrolled device verifies it using a pinned public key. Direct QUIC connections carry encrypted data; a self-hosted relay provides rendezvous and fallback. No default public discovery or public relays are enabled.'),
 ('03','Build & initialize','Start with two independent device identities.',15,'Install Rust 1.95, clone and build the repository. Run the admin key generator on a trusted admin machine, and initialize a persistent key on every device. Copy only the public endpoint IDs to the admin. Never distribute admin.key or the device secret keys.'),
 ('04','Authorize & sign','The signed bundle is your network constitution.',20,'Author bundle.toml with membership, unique virtual IPv4 addresses, names, relay URLs and explicit policy. Sign it with the admin key and verify with the pinned admin public key. The monotonic serial is persisted to prevent rollback. Copy the signed bundle and admin public key to both enrolled devices.'),
 ('05','Configure & start','Install the bundle on each macOS or Linux node.',19,'Put device.key, bundle.signed and node.toml in /etc/irohnet. Set admin_pubkey and bundle_path, then start the daemon with root privileges for TUN/utun. The optional loopback DNS responder uses signed .mesh records; configure the OS resolver separately. For persistent operation use the launchd or systemd packaging.'),
 ('06','Enroll new peers','One-time invitation. Explicit admin approval.',15,'Once bootstrapped, the admin runs irohnet invite with the admin key, bundle TOML and a device name. The joining device runs the generated sudo irohnet join command and proves its endpoint-key ownership in an ephemeral QUIC session. The admin approves and signs a bumped serial. The joiner verifies the bundle; seed the updated bundle to an existing online peer using --push-bundle or an atomic copy. The token defaults to ten minutes. The admin signing key never leaves the admin machine. A strictly allowlisted relay may not accept the fresh ephemeral inviter ID or the not-yet-enrolled joining ID. Arrange a reachable direct/LAN enrollment path or appropriately authorized enrollment relay access; remote enrollment is not guaranteed merely by creating an invite.'),
 ('07','Open an SSH session','A name becomes a virtual IP, then a proven key.',15,'With mesh DNS and OS split-DNS configured, ssh server.mesh resolves locally to 10.77.0.2. The OS sends an IPv4 packet into TUN/utun. EasyTier selects the peer tunnel; MeshGuard checks source/destination binding and policy before iroh sends encrypted QUIC. The receiver verifies the proven remote key and checks policy again before EasyTier delivers the packet to SSH. The DNS query itself is local, not forwarded over the mesh.'),
 ('08','Direct vs. relay','One encrypted session. Two possible underlay paths.',15,'iroh prefers direct UDP after NAT traversal. If a direct path is unavailable, a configured private relay can forward encrypted QUIC packets without decrypting them. The relay is not the trust authority. Without a relay, peers need usable direct reachability/address hints. The minimal endpoint preset disables n0 DNS/pkarr discovery and default relays. MeshPathSelector rejects underlay paths through the virtual subnet and configured exclusions.'),
 ('09','Run your private relay','Rendezvous and fallback without public relay dependency.',15,'For a private relay, install iroh-relay v1.6.0 on a public VPS. Configure TLS, min_protocol_version=iroh-relay-v3, endpoint allowlist and rate limits. Add its HTTPS URL to the signed bundle; configure require_relay_v3 on each node. Update the relay allowlist when membership changes. Relay setup and direct connectivity are deployment-dependent.'),
 ('10','MeshGuard','Allowed traffic passes. Everything else is denied.',14,'MeshGuard applies both inbound and outbound checks. It binds the virtual address to the proven Ed25519 key, validates packet types and IPv4/L4 structure, rejects fragments, and applies explicit TCP/UDP/ICMP rules. Bounded connection tracking allows replies for permitted flows without opening the reverse direction. The example allows SSH on TCP/22 but blocks an ungranted port and spoofed source addresses.'),
 ('11','Change policy & revoke','One new signature propagates through reachable peers.',14,'Increment the serial, sign the changed bundle, and seed it to one online node. Peer gossip over irohnet/bundle/1 propagates the new signed policy. Each receiving node verifies the signature and persisted serial, updates allowlist/policy/DNS, flushes conntrack and closes revoked connections. Disconnected peers update only after they receive the bundle; some address/route changes may need restart.'),
 ('12','Subnet & exit routes','Extend the mesh only with explicit grants.',14,'A signed gateway may advertise a LAN subnet or be an exit node. A policy rule must separately grant access to the destination CIDR or exit. Clients accept subnet routes by default, can opt out, and explicitly opt in to an exit node with use_exit_node. EasyTier uses smoltcp userspace proxying. Traffic outside the gateway is no longer protected by the mesh tunnel itself.'),
 ('13','Benefits & trade-offs','Control comes with responsibility.',18,'Benefits: self-controlled trust, direct connectivity, private relay, stable names and IPs, explicit per-service policy, no always-online controller, coexistence with Tailscale through scoped DNS and path exclusions. Trade-offs: manage the admin key, signed bundles and relay availability; IPv4-only overlay; no default public discovery; revocations depend on propagation; static mode lacks the signed-bundle guard; this is not an anonymity service or a security audit. Default key exchange is classical, not post-quantum.'),
 ('14','Verify & operate','Your mesh is ready when the checks pass.',12,'Check meshctl status or irohnet status, confirm signed-bundle mode and serial, test .mesh resolution, ping if ICMP is allowed, SSH on the authorized port, and inspect direct/relayed path and guard counters. Keep the admin key off normal nodes, maintain relay and bundle configuration, and review the security and operations guides. The repo documents testing, but this explainer does not independently execute the VPN.')]
starts=[]; at=0
for s in SCENES: starts.append(at); at+=s[3]
DUR=at

def n(v):return f'{v:.6f}'.rstrip('0').rstrip('.') or '0'
def txt(x,y,s,sz=24,fill=T,weight=500,anchor='start',mono=False):
 return f'<text x="{x}" y="{y}" fill="{fill}" font-size="{sz}" font-weight="{weight}" text-anchor="{anchor}" font-family="{"ui-monospace, SFMono-Regular, Consolas, monospace" if mono else "Inter, Arial, sans-serif"}">{esc(str(s))}</text>'
def lines(x,y,ss,sz=22,fill=M,step=None,mono=False,weight=400):return ''.join(txt(x,y+j*(step or sz*1.4),s,sz,fill,weight,mono=mono) for j,s in enumerate(ss))
def rect(x,y,w,h,fill='#0c1b29',stroke=L,r=18,sw=1.2,extra=''):return f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{r}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}" {extra}/>'
def path(d,col=C,sw=2.4,dash='',op=1,extra=''):return f'<path d="{d}" fill="none" stroke="{col}" stroke-width="{sw}" stroke-linecap="round" stroke-linejoin="round" opacity="{op}" {("stroke-dasharray=\""+dash+"\"") if dash else ""} {extra}/>'
def circle(x,y,r,fill,stroke='none',sw=1):return f'<circle cx="{x}" cy="{y}" r="{r}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"/>'
def pill(x,y,s,col=C,w=None):
 w=w or max(90,len(s)*9.5+26); return rect(x,y,w,31,fill='#112332',stroke=col,r=15,sw=.8)+txt(x+w/2,y+21,s,15,col,650,'middle',True)
def label(x,y,s,col=M):return txt(x,y,s.upper(),15,col,700,mono=True)
def icon(kind,x,y,col=C,scale=1):
 # consistent line illustrations
 defs={
 'laptop':'M-30 -23 H30 V15 H-30 Z M-39 23 H39 L31 15 H-31 Z M-8 18 H8',
 'server':'M-27 -28 H27 V28 H-27 Z M-27 -9 H27 M-27 10 H27 M-19 -18 H-16 M-19 0 H-16 M-19 19 H-16 M2 -18 H19 M2 0 H19 M2 19 H19',
 'key':'M-4 -14 A14 14 0 1 0 -4 14 A14 14 0 1 0 -4 -14 M9 0 H31 M23 0 V10 M30 0 V7',
 'shield':'M0 -29 L27 -19 V1 Q25 21 0 31 Q-25 21 -27 1 V-19 Z M-12 0 L-3 9 L14 -10',
 'file':'M-23 -29 H10 L24 -15 V29 H-23 Z M10 -29 V-15 H24 M-12 -5 H12 M-12 5 H12 M-12 15 H7',
 'lock':'M-21 -5 H21 V25 H-21 Z M-14 -5 V-16 A14 14 0 0 1 14 -16 V-5 M0 7 V15',
 'cloud':'M-28 17 H27 Q44 16 43 2 Q43 -11 29 -13 Q23 -34 4 -27 Q-12 -28 -18 -13 Q-38 -13 -39 4 Q-39 17 -28 17 Z',
 'router':'M-33 -4 H33 V23 H-33 Z M-24 8 H-21 M-13 8 H-10 M20 8 H25 M-20 -4 V-21 M20 -4 V-21 M-11 -15 Q0 -24 11 -15 M-5 -9 Q0 -13 5 -9',
 'terminal':'M-31 -24 H31 V24 H-31 Z M-31 -12 H31 M-20 -3 L-10 6 L-20 15 M-2 15 H16',
 'globe':'M0 -29 A29 29 0 1 0 0 29 A29 29 0 1 0 0 -29 M0 -29 C-22 -15 -22 15 0 29 M0 -29 C22 -15 22 15 0 29 M-28 0 H28 M-23 -17 H23 M-23 17 H23',
 'check':'M-20 0 L-7 14 L21 -18', 'cross':'M-16 -16 L16 16 M16 -16 L-16 16',
 'phone':'M-17 -30 H17 V30 H-17 Z M-6 -21 H6 M-4 21 H4',
 'dns':'M-28 -20 H28 V20 H-28 Z M-16 -10 H14 M-16 0 H6 M-16 10 H17',
 'qr':'M-28 -28 H-8 V-8 H-28 Z M8 -28 H28 V-8 H8 Z M-28 8 H-8 V28 H-28 Z M8 8 H15 V15 H28 V28 H20 M8 21 V28 M0 -28 V-17 M-28 0 H-17 M0 0 H7 V7 M20 0 H28',
 'person':'M0 -29 A12 12 0 1 0 0 -5 A12 12 0 1 0 0 -29 M-25 26 Q-25 0 0 0 Q25 0 25 26 Z',
 'gear':'M0 -29 L8 -25 L10 -15 L20 -12 L28 -8 L28 8 L20 12 L10 15 L8 25 L0 29 L-8 25 L-10 15 L-20 12 L-28 8 L-28 -8 L-20 -12 L-10 -15 L-8 -25 Z M0 -10 A10 10 0 1 0 0 10 A10 10 0 1 0 0 -10',
 }
 return f'<g transform="translate({x} {y}) scale({scale})">'+path(defs[kind],col,2.5)+'</g>'
def reveal(s,i,offset=0.6,fade=.5):
 # synchronized full timeline opacity fade; hold while scene visible. hidden by parent otherwise
 st=starts[i]+offset; e=starts[i]+SCENES[i][3]-.2
 times=[0,st,st+fade,e,e+.1,DUR]; vals=[0,0,1,1,0,0]
 if st<=0: times=times[1:];vals=vals[1:]
 if e+.1>=DUR: times=times[:-1];vals=vals[:-1]
 return '<g class="reveal" opacity="0">'+s+f'<animate attributeName="opacity" dur="{DUR}s" repeatCount="indefinite" keyTimes="{";".join(n(t/DUR) for t in times)}" values="{";".join(map(str,vals))}"/></g>'
def pulse(d,col=C,period=2.7,delay=0,r=5):
 return f'<g class="moving"><circle r="{r+9}" fill="{col}" opacity=".12"><animateMotion path="{d}" dur="{period}s" begin="{delay}s" repeatCount="indefinite"/></circle><circle r="{r}" fill="{col}"><animateMotion path="{d}" dur="{period}s" begin="{delay}s" repeatCount="indefinite"/></circle></g>'
def wire(d,col=C,dash='',period=2.6,flow=True,op=1):
 return path(d,col,7,dash,.10*op)+path(d,col,2.1,dash,.7*op)+(pulse(d,col,period,0,4.5) if flow else '')
def node(x,y,w,h,kind,title,sub,tag='',col=C):
 s=rect(x,y,w,h,'#0b1c2a',col,r=19,sw=1.35)+circle(x+43,y+45,29,'#102c37')+icon(kind,x+43,y+45,col,.63)
 s+=txt(x+83,y+40,title,23,T,700)+txt(x+83,y+67,sub,17,M,450,mono=True)
 if tag:s+=pill(x+17,y+h-43,tag,col)
 return s

def box(x,y,w,h,title,body,col=C,kind=None):
 s=rect(x,y,w,h,'#0b1b28',L,16)+rect(x,y,5,h,col,col,2,0)
 pos=x+22
 if kind:s+=icon(kind,x+40,y+36,col,.48);pos=x+68
 s+=txt(pos,y+44,title,24,T,700)+lines(x+23,y+82,body,21,M,29)
 return s

def term(x,y,w,h,title,rows,sz=21):
 s=rect(x,y,w,h,'#07141e',L,15)+rect(x,y,w,39,'#122333','none',15,0)+rect(x,y+26,w,13,'#122333','none',0,0)
 for j,col in enumerate([R,G,C]):s+=circle(x+19+j*17,y+20,4,col)
 s+=txt(x+79,y+26,title,15,M,650,mono=True)
 for j,row in enumerate(rows):
  if isinstance(row,tuple): t,col=row
  else:t,col=row,(M if row.startswith('#') else T)
  s+=txt(x+20,y+69+j*(sz+9),t,sz,col,500,mono=True)
 return s

def info(x,y,w,h,title,body,col=C):return rect(x,y,w,h,'#0e2230',col,14,.8)+label(x+19,y+26,title,col)+lines(x+19,y+59,body,20,T,27)
def hexagon(x,y,r,stroke=C,fill='#0e2c37'):
 pts=' '.join(f'{x+r*math.cos(math.radians(60*j-30)):.2f},{y+r*math.sin(math.radians(60*j-30)):.2f}' for j in range(6));return f'<polygon points="{pts}" fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>'

def chapter(i,body,foot):
 st=starts[i];end=st+SCENES[i][3]; num,name,subtitle,dur,_=SCENES[i]
 # gentle fade only at beginning and end; no overlap, background constant
 if i==0: times=[0,end-.4,end,DUR]; vals=[1,1,0,0]
 elif end==DUR:times=[0,st,st+.4,end-.45,end];vals=[0,0,1,1,0]
 else:times=[0,st,st+.4,end-.4,end,DUR];vals=[0,0,1,1,0,0]
 a=f'<animate attributeName="opacity" dur="{DUR}s" repeatCount="indefinite" keyTimes="{";".join(n(t/DUR) for t in times)}" values="{";".join(map(str,vals))}"/>'
 head=label(56,83,f'{num} / {len(SCENES):02d}     {name}',G)+txt(56,149,subtitle,47,T,750)
 foots=rect(56,690,1328,63,'#0b1d2a',L,12)+circle(78,720,4,C)+txt(95,727,foot,23,T,500)
 return f'<g id="scene-{i+1:02d}" class="scene {"intro" if i==0 else ""}" opacity="{1 if i==0 else 0}">{a}{head}{body}{foots}</g>'

svgparts=[]
# 01. Cold open with network geometry. Left typography, right mesh, all key nodes equal.
i=0
s=txt(56,267,'irohnet',102,T,800)+txt(60,320,'PRIVATE MESH VPN',24,G,700,mono=True)+lines(60,369,['A secure network of your devices,','governed by your own signed policy.'],30,M,43)
s+=pill(60,480,'Ed25519 identity',C,205)+pill(279,480,'QUIC transport',C,185)+pill(60,525,'Signed policy',G,205)+pill(279,525,'macOS / Linux',G,185)
s+=txt(60,603,'EasyTier + iroh + MeshGuard',24,T,550)
pts=[(967,239),(1164,292),(1274,448),(1091,568),(864,526),(780,361)]
for a,b in [(0,1),(0,5),(0,3),(1,2),(1,4),(2,3),(3,4),(4,5),(2,5)]:
 p,q=pts[a],pts[b];s+=wire(f'M{p[0]} {p[1]} L{q[0]} {q[1]}',C,period=2.5+(a+b)%3*.5,op=.65)
for j,(x,y) in enumerate(pts):
 s+=circle(x,y,65,'url(#nodeAura)')+hexagon(x,y,46,C if j!=1 else G)+icon(['laptop','key','server','router','laptop','server'][j],x,y,C if j!=1 else G,.69)
 s+=txt(x,y+70,['laptop','identity','server','gateway','desktop','peer'][j],19,M,500,'middle')
svgparts.append(chapter(i,s,'Private by design • Decentralized connectivity • Owner-controlled authorization'))
# 02 planes
s=rect(56,190,1328,132,'#111d29','#55483b',18)+icon('key',112,253,G,1.04)+txt(172,233,'OFFLINE ADMIN AUTHORITY',22,G,700)+txt(172,271,'Signs membership, addresses, access policy and routes',25,T,500)+pill(1033,240,'bundle.signed',G,283)
s+=wire('M720 322 V357 H240 V393',G,'7 8',3.6)+wire('M720 322 V393',G,'7 8',3.1)+wire('M720 357 H1200 V393',G,'7 8',3.8)
s+=node(56,393,368,130,'laptop','macbook.mesh','10.77.0.1','MeshGuard')+node(536,393,368,130,'server','server.mesh','10.77.0.2','MeshGuard')+node(1016,393,368,130,'router','gateway.mesh','10.77.0.3','MeshGuard')
s+=wire('M424 459 H536',C,period=1.6)+wire('M904 459 H1016',C,period=1.7)+wire('M240 523 V552 H1200 V523',C,period=4)
s+=node(546,578,348,88,'cloud','Private relay','encrypted fallback','',G)
s+=wire('M240 552 V624 H546',G,'6 9',period=3)+wire('M894 624 H1200 V552',G,'6 9',period=3)
svgparts.append(chapter(1,s,'Gold = signed authority / optional relay   •   Cyan = encrypted peer links'))
# 03 build
s=term(56,190,1328,140,'01  /  BUILD  ·  Rust 1.95',[('git clone https://github.com/FellowTraveler/irohnet.git',C),'cd irohnet && cargo build --release -p easytier-iroh --bin irohnet'],23)
s+=reveal(term(56,355,640,222,'02  /  TRUSTED ADMIN MACHINE',['irohnet bundle keygen --out admin.key',('# Keep admin.key off mesh nodes',G),'# Share admin.pub only'],21),2,1.4)
s+=reveal(term(744,355,640,222,'03  /  EACH DEVICE',['sudo irohnet init \\', '  --key /etc/irohnet/device.key',('# Share the printed endpoint_id',C)],21),2,3.3)
s+=reveal(icon('key',103,626,G,.6)+txt(145,634,'Admin signs policy',23,T,600)+icon('key',793,626,C,.6)+txt(835,634,'Device proves its own identity',23,T,600),2,5)
svgparts.append(chapter(2,s,'Install the built irohnet binary on each node and the trusted admin machine.'))
# 04 bundle example split terminal and signature flow
s=term(56,190,644,460,'bundle.toml  ·  illustrative IDs',['version = 1','serial = 1','network_name = "irohnet"','subnet = "10.77.0.0/16"','relay_urls = ["https://relay.example.com/"]','', '[[devices]]','name = "macbook"','endpoint_id = "<MACBOOK_ID>"','ipv4 = "10.77.0.1"','', '[[devices]]','name = "server"','endpoint_id = "<SERVER_ID>"','ipv4 = "10.77.0.2"'],18)
# adjust spacing 18+9=27; 15*27=378 + 69=447 fits
s+=term(726,190,658,210,'bundle.toml  ·  explicit allow rule',['[[policy.rules]]','src = ["device:macbook"]','dst = ["device:server"]','proto = "tcp"','ports = [22]'],19)
s+=reveal(term(726,418,658,144,'SIGN OFFLINE',['irohnet bundle sign --admin-key admin.key \\','  --in bundle.toml --out bundle.signed'],20),3,3.4)
s+=reveal(info(726,578,658,80,'VERIFICATION',['Pinned admin.pub + persisted serial → accepted'],G),3,5.8)
svgparts.append(chapter(3,s,'Only the admin can authorize a new member or permission. Increment serial for every update.'))
# 05 config
s=term(56,190,755,350,'/etc/irohnet/node.toml',['key_path = "/etc/irohnet/device.key"','admin_pubkey = "<ADMIN_PUBKEY>"','bundle_path = "/etc/irohnet/bundle.signed"','require_relay_v3 = true','exclude_cidrs = ["100.64.0.0/10"]','dns_listen_addr = "127.0.0.1:10053"','dns_tld = "mesh"'],22)
s+=term(56,556,755,109,'START ON BOTH NODES',['sudo irohnet up --config /etc/irohnet/node.toml'],22)
s+=reveal(box(838,190,546,142,'1. Provision',['Copy bundle.signed + public admin key.','Keep each device.key private.'],G,'file'),4,1.6)
s+=reveal(box(838,347,546,142,'2. Start',['The daemon verifies membership,','then creates the TUN/utun interface.'],C,'terminal'),4,3)
s+=reveal(box(838,504,546,161,'3. Optional mesh DNS',['macOS: configure /etc/resolver/mesh','Linux: configure systemd-resolved','Scope .mesh only; leave Tailscale alone.'],C,'dns'),4,5)
svgparts.append(chapter(4,s,'The example uses a configured private relay; see the relay chapter for how to deploy it.'))
# 06 invite
s=term(56,190,1328,120,'ADMIN  ·  create invite (example)',['irohnet invite --admin-key admin.key --bundle-toml bundle.toml --name laptop'],22)
s+=node(56,354,348,122,'person','Admin machine','ephemeral inviter','Approval required',G)+node(1036,354,348,122,'laptop','New laptop','device.key','Proves endpoint ID',C)
s+=reveal(rect(537,342,366,146,'#102331',G,17)+icon('qr',604,415,G,.95)+txt(663,395,'One-time token',24,T,700)+txt(663,426,'10 min default',20,M)+txt(663,455,'illustrative QR',17,G,500),5,1.3)
s+=wire('M404 415 H537',G,period=2.2)+wire('M903 415 H1036',C,period=2.0)
s+=reveal(term(56,512,1328,115,'NEW DEVICE  ·  use the actual generated invite',['sudo irohnet join \'irohnet://invite/...\''],24),5,3.2)
s+=reveal(txt(56,655,'Approve → sign serial + 1 → joiner verifies → seed updated bundle to an existing peer',23,G,650),5,6)
svgparts.append(chapter(5,s,'Admin key stays on the trusted admin machine. The invitation never carries its private key.'))
# 07 packet path
s=rect(56,190,1328,101,'#0b1e2b',L,14)+icon('terminal',96,240,C,.62)+txt(144,231,'ssh server.mesh',31,T,700,mono=True)+txt(144,265,'Local DNS: server.mesh → 10.77.0.2',23,M,mono=True)+pill(1070,226,'127.0.0.1:10053',G,285)
# devices columns and central
s+=rect(56,317,450,344,'#0b1926',L,18)+rect(934,317,450,344,'#0b1926',L,18)
s+=label(78,346,'MACBOOK  ·  10.77.0.1',C)+label(956,346,'SERVER  ·  10.77.0.2',C)
for x in [78,956]:
 for j,(a,b,k,col) in enumerate([('OS / application','IPv4 packet','laptop',T),('EasyTier / TUN','virtual routing','router',C),('MeshGuard','key + IP + policy','shield',G),('iroh endpoint','Ed25519 + TLS 1.3','key',C)]):
  yy=360+j*72;s+=rect(x,yy,406,59,'#102230',col,10,.8)+icon(k,x+29,yy+29,col,.42)+txt(x+58,yy+24,a,21,T,650)+txt(x+58,yy+47,b,16,M,mono=True)
 for yy in [419,491,563]:s+=path(f'M{x+203} {yy} V{yy+13}',C,2)
s+=reveal(wire('M484 606 H720 H956',C,period=2.3)+icon('lock',720,551,C,.82)+txt(720,510,'Encrypted QUIC',26,T,700,'middle')+txt(720,649,'Datagram / stream',18,M,600,'middle'),6,2)
s+=reveal(wire('M281 371 V598',C,period=2.2,op=.35)+wire('M1159 598 V371',C,period=2.2,op=.35),6,4)
svgparts.append(chapter(6,s,'Both guards enforce the signed policy; the receiving app never has to know an iroh public key.'))
# 08 relay / direct
s=rect(56,196,1328,462,'#0b1926',L,18)+node(83,343,343,136,'laptop','Home / Wi-Fi','behind NAT','Ed25519 key A')+node(1014,343,343,136,'server','Remote / CGNAT','behind NAT','Ed25519 key B')
s+=wire('M426 411 H1014',C,period=2.25)+txt(720,381,'DIRECT UDP / QUIC',26,C,750,'middle')+txt(720,443,'preferred when reachable',20,M,450,'middle')
s+=reveal(node(531,520,378,113,'cloud','Self-hosted relay','rendezvous + fallback','',G),7,2)
s+=reveal(wire('M254 479 V577 H531',G,'7 8',3.0)+wire('M909 577 H1186 V479',G,'7 8',3.0)+txt(720,499,'ENCRYPTED FALLBACK',19,G,650,'middle'),7,3.2)
s+=pill(83,225,'No public discovery',G,265)+pill(365,225,'No default public relays',G,302)+pill(684,225,'Exclude mesh / Tailscale paths',C,393)
svgparts.append(chapter(7,s,'The relay cannot decrypt peer payloads, but can observe metadata or disrupt availability.'))
# 09 deployment relay
s=term(56,190,1328,142,'VPS  ·  BUILD RELAY 1.6.0',['cargo install --locked --git https://github.com/n0-computer/iroh \\','  --tag v1.6.0 --features server iroh-relay'],23)
s+=reveal(box(56,354,644,153,'Public VPS',['TLS certificate + public DNS hostname','TCP 80/443 · UDP 7842 (QAD)'],G,'cloud'),8,1.7)
s+=reveal(box(724,354,660,153,'Relay authorization',['iroh-relay-v3 · endpoint allowlist','Rate limits · metrics private'],G,'shield'),8,3)
s+=reveal(term(56,527,1328,135,'DEPLOY  ·  from repo root',['sudo IROH_RELAY_BIN=/path/to/iroh-relay ./deploy/relay/install-relay.sh','# Edit relay.toml, then systemctl enable --now iroh-relay'],22),8,5)
svgparts.append(chapter(8,s,'Put the relay URL in the signed bundle. Add newly enrolled keys to the relay allowlist.'))
# 10 guard
s=node(56,220,331,111,'laptop','macbook.mesh','10.77.0.1','')+node(1053,220,331,111,'server','server.mesh','10.77.0.2','')
s+=rect(486,199,468,132,'#102330',G,18)+icon('shield',539,264,G,.91)+txt(602,253,'MeshGuard',31,T,750)+txt(602,287,'ingress AND egress',20,G,550,mono=True)
s+=wire('M387 264 H486',C,period=1.5)+wire('M954 264 H1053',C,period=1.5)
rows=[(356,'TCP 22','Explicit SSH rule + tracked replies','ALLOWED',C,'check'),(454,'TCP 443','No matching rule in this example','DENIED',R,'cross'),(552,'Spoofed IP','Source address does not own remote key','DENIED',R,'cross')]
for j,(y,a,b,c,col,k) in enumerate(rows):
 z=rect(56,y,1328,84,'#0c1d2b',L,12)+txt(83,y+35,a,25,T,700,mono=True)+txt(83,y+62,b,20,M)+path(f'M600 {y+42} H1130',col,2,'7 7' if col==R else '',.45)+pulse(f'M600 {y+42} H{1130 if col==C else 940}',col,2.5,0,4)+icon(k,1194,y+42,col,.68)+txt(1240,y+50,c,22,col,750)
 s+=reveal(z,9,.9+j*2)
svgparts.append(chapter(9,s,'Unrecognized packet types, invalid IPv4/L4 headers and IPv4 fragments fail closed.'))
# 11 revocation
s=rect(56,190,1328,130,'#111d29','#55483b',15)+icon('file',114,255,G,.85)+txt(168,237,'bundle.signed   serial 1 → serial 2',32,T,700,mono=True)+txt(168,276,'Admin removes one member, signs again, seeds one online node.',24,M)
s+=wire('M720 320 V356 H249 V389',G,'7 8',3.2)+node(56,389,386,132,'laptop','Peer A','serial 2 verified','Updated policy',C)+node(527,389,386,132,'server','Peer B','serial 2 verified','Updated policy',C)+node(998,389,386,132,'laptop','Revoked peer','no longer enrolled','Connection closed',R)
s+=reveal(wire('M442 449 H527',G,'7 6',1.9)+txt(484,367,'bundle gossip',19,G,650,'middle'),10,2)
s+=reveal(path('M913 449 H998',R,2,'7 7',.6)+icon('cross',955,449,R,.68)+pill(998,544,'QUIC close: 0x1003',R,386),10,4)
s+=reveal(info(56,548,857,109,'ON EACH NODE',['Verify signature + monotonic serial; update allowlist, guard and DNS.','Flush connection tracking; close revoked live connections.'],C),10,6)
svgparts.append(chapter(10,s,'Revocation is immediate locally after the update arrives—not instant on disconnected peers.'))
# 12 routes
s=node(56,308,349,142,'laptop','Roaming laptop','10.77.0.1','Signed member')+node(546,308,349,142,'router','Gateway','10.77.0.3','Signed grants',G)
s+=wire('M405 379 H546',C,period=1.8)+label(456,292,'Mesh',C)
s+=reveal(node(1030,201,354,121,'server','Home LAN','192.168.50.0/24','',G)+wire('M895 354 H960 V261 H1030',G,period=2.3)+node(1030,465,354,121,'globe','Internet','via chosen exit','',G)+wire('M895 407 H960 V526 H1030',G,period=2.3),11,2.3)
s+=reveal(info(56,480,440,161,'CLIENT POLICY',['Allow CIDR or exit explicitly.','Subnet routes can be disabled.','Exit routing is opt-in.'],C)+info(546,480,440,161,'GATEWAY',['advertise_routes or exit_node','must be admin-signed.','smoltcp userspace proxy.'],G),11,5)
svgparts.append(chapter(11,s,'The encrypted mesh tunnel ends at the gateway. LAN/Internet traffic needs its own protection.'))
# 13 tradeoffs
s=rect(56,190,644,470,'#0b202a','#315e61',17)+rect(740,190,644,470,'#201d22','#70523b',17)+icon('check',96,231,C,.63)+txt(135,242,'WHY USE IT',29,C,750)+icon('gear',780,231,G,.63)+txt(822,242,'WHAT YOU OWN',29,G,750)
pros=[('Your own trust root','Signed membership, routes and port rules.'),('Peer-to-peer connectivity','No always-online policy controller.'),('Stable names + addresses','Private .mesh DNS and virtual IPv4.'),('Private infrastructure','No default public relay/discovery.'),('Tailscale coexistence','Scoped DNS and configured path exclusions.')]
cons=[('Operational work','Protect admin key; manage bundles and relay.'),('Reachability is conditional','Relay or usable direct address hints required.'),('IPv4 overlay only','IPv6 overlay is rejected; classical key exchange.'),('Propagation matters','Offline peers cannot receive revocation yet.'),('Not an anonymity or audit guarantee','Static mode lacks signed-bundle MeshGuard.')]
for j,(a,b) in enumerate(pros):
 y=289+j*70;s+=reveal(circle(91,y-7,4,C)+txt(108,y,a,24,T,700)+txt(108,y+28,b,20,M),12,.5+j*.45)
for j,(a,b) in enumerate(cons):
 y=289+j*70;s+=reveal(circle(775,y-7,4,G)+txt(792,y,a,24,T,700)+txt(792,y+28,b,20,M),12,2.5+j*.45)
svgparts.append(chapter(12,s,'Designed for privately administered networks—not a drop-in consumer VPN or public anonymity network.'))
# 14 finish
s=term(56,190,822,247,'VERIFY  ·  example commands',['irohnet info --config /etc/irohnet/node.toml','meshctl status','ssh server.mesh','# ping only if ICMP is granted','meshctl status --json'],22)
s+=reveal(box(908,190,476,247,'What to check',['Signed-bundle mode / serial','Direct or relayed path','Expected DNS / addresses','Guard counters; allowed services'],C,'check'),13,1.3)
s+=reveal(rect(56,460,1328,194,'#0b2330',C,18)+icon('shield',131,552,C,1.3)+txt(211,525,'Your network. Your keys. Your rules.',44,T,750)+txt(213,569,'Read README.md, SECURITY.md, docs/RELAY.md and docs/OPERATIONS.md.',24,M)+txt(213,612,'github.com/FellowTraveler/irohnet',27,C,650,mono=True),13,3.6)
svgparts.append(chapter(13,s,'Built on EasyTier 2.7.1 and iroh 1.6.0 • Signed-bundle mode • macOS and Linux'))

# Scene-independent shell and timer. Explicit native SMIL only, no JS in SVG.
defs='''<defs>
<linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#071019"/><stop offset=".65" stop-color="#0b1927"/><stop offset="1" stop-color="#07111b"/></linearGradient>
<radialGradient id="ambient"><stop stop-color="#1a6974" stop-opacity=".26"/><stop offset="1" stop-color="#0b1927" stop-opacity="0"/></radialGradient>
<radialGradient id="nodeAura"><stop stop-color="#76edf0" stop-opacity=".22"/><stop offset="1" stop-color="#76edf0" stop-opacity="0"/></radialGradient>
<pattern id="grid" width="44" height="44" patternUnits="userSpaceOnUse"><path d="M44 0 H0 V44" fill="none" stroke="#82bdc8" stroke-opacity=".06"/></pattern>
</defs>'''
style='''<style>text{font-kerning:normal} @media (prefers-reduced-motion: reduce){svg:not(.allow-motion) .scene{opacity:0!important}svg:not(.allow-motion) .intro{opacity:1!important}svg:not(.allow-motion) .intro .moving{display:none}svg:not(.allow-motion) .progress{display:none}}</style>'''
shell=f'<rect width="1440" height="810" fill="url(#bg)"/><ellipse cx="1160" cy="330" rx="700" ry="510" fill="url(#ambient)"/><rect width="1440" height="810" fill="url(#grid)"/>'+path('M56 49 H1384',L,1.2)+label(56,35,'IROHNET   /   ANIMATED FIELD GUIDE',C)+txt(1384,35,'PRIVATE MESH  •  SIGNED-BUNDLE MODE',15,M,600,'end',True)
shell+=rect(56,773,1328,5,'#223a4a','none',2,0)+f'<rect class="progress" x="56" y="773" width="0" height="5" rx="2" fill="{C}"><animate attributeName="width" from="0" to="1328" dur="{DUR}s" repeatCount="indefinite"/></rect>'
for t in starts[1:]:shell+=rect(56+1328*t/DUR-1,769,2,13,'#b7c5ca','none',0,0)
shell+=txt(56,797,'SOURCE: FellowTraveler/irohnet  ·  main @ 4a91b2e',13,D,500,mono=True)+txt(1384,797,f'{len(SCENES)} CHAPTERS  /  {DUR//60}:{DUR%60:02d}',13,D,600,'end',True)
svg=f'<svg xmlns="http://www.w3.org/2000/svg" id="irohnet-animation" width="1440" height="810" viewBox="0 0 1440 810" role="img" aria-labelledby="svgtitle svgdesc"><title id="svgtitle">IrohNet — animated field guide</title><desc id="svgdesc">A {DUR}-second chaptered animated overview of IrohNet signed-bundle mode, build, configuration, enrollment, SSH, NAT, relays, MeshGuard, policy updates, routing, and limitations.</desc>{defs}{style}{shell}{"".join(svgparts)}</svg>'
(OUT/'irohnet-explainer.svg').write_text(svg)
(OUT/'chapters.json').write_text(json.dumps([dict(num=s[0],title=s[1],headline=s[2],duration=s[3],start=starts[i],narration=s[4]) for i,s in enumerate(SCENES)],indent=2))
print('Timeline:',DUR,'seconds; SVG bytes:',len(svg))
