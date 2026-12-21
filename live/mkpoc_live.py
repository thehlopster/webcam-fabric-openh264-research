import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bits
def split(b):
    i=0; out=[]
    while i < len(b):
        j=b.find(b'\x00\x00\x01', i)
        if j<0: break
        st=j+3; k=b.find(b'\x00\x00\x01', st); k=len(b) if k<0 else k
        out.append((b[st]&0x1f, b[st], b[st+1:k])); i=k
    return out
src=open(sys.argv[1],'rb').read()
sub_sps_h=int(sys.argv[2]); first_mb=int(sys.argv[3]); outpath=sys.argv[4]
ns=split(src)
sps=[b for t,h,b in ns if t==7][0]; pps=[b for t,h,b in ns if t==8][0]; idr=[b for t,h,b in ns if t==5][0]
r=bits.R(bits.unesc(sps)); prof=r.u(8); r.u(8); r.u(8); r.ue()
if prof in (100,110,122,244,44,83,86,118,128,138,139,134,135):
    ch=r.ue()
    if ch==3: r.u(1)
    r.ue(); r.ue(); r.u(1); r.u(1)
l2fnm4=r.ue(); poct=r.ue()
if poct==0: poclsb=r.ue()
mr=r.ue(); gaps=r.u(1); w=r.ue(); h=r.ue(); fmo=r.u(1)
if not fmo: r.u(1)
d8=r.u(1); crop=r.u(1)
if crop: [r.ue() for _ in range(4)]
rr=bits.R(bits.unesc(idr)); rr.ue(); rr.ue(); rr.ue(); fn=rr.u(l2fnm4+4); idrp=rr.ue()
out=bytearray()
out+=b'\x00\x00\x00\x01'+bytes([0x67])+sps
out+=b'\x00\x00\x00\x01'+bytes([0x68])+pps
w2=bits.W(); w2.u(83,8); w2.u(0xC0,8); w2.u(10,8)
w2.ue(0); w2.ue(1); w2.ue(0); w2.ue(0); w2.u(0,1); w2.u(0,1)
w2.ue(l2fnm4); w2.ue(poct)
if poct==0: w2.ue(poclsb)
w2.ue(mr); w2.u(1,1); w2.ue(w); w2.ue(sub_sps_h)
w2.u(1,1); w2.u(d8,1); w2.u(0,1); w2.u(0,1)
w2.u(0,1); w2.u(0,2); w2.u(0,1); w2.u(1,2); w2.u(0,1); w2.u(1,1); w2.u(0,1)
rbsp=w2.bytes()+b'\x80'
out+=b'\x00\x00\x00\x01'+bytes([0x6F])+bits.esc(rbsp)
out+=b'\x00\x00\x00\x01'+bytes([0x65])+idr
h2=bits.W(); h2.ue(first_mb); h2.ue(2); h2.ue(0); h2.u(fn,l2fnm4+4); h2.ue(idrp)
if poct==0: h2.u(0,poclsb+4)
h2.u(0,1); h2.u(0,1); h2.se(-4); h2.ue(0); h2.se(0); h2.se(0)
h2.ue(0)
for _ in range(16): h2.u(1,1)
h2.ue(0); h2.ue(3)
h2.bits.append(1)
while len(h2.bits)%8: h2.bits.append(0)
out+=b'\x00\x00\x00\x01'+bytes([0x74])+bytes([0x40,0x80,0x04])+bits.esc(h2.bytes())
open(outpath,'wb').write(bytes(out)); print(outpath,len(out))
