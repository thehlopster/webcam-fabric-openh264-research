import sys
class R:
    def __init__(s,b): s.b=b; s.p=0
    def u(s,n):
        v=0
        for _ in range(n):
            v=(v<<1)|((s.b[s.p>>3]>>(7-(s.p&7)))&1); s.p+=1
        return v
    def ue(s):
        z=0
        while s.u(1)==0: z+=1
        return (1<<z)-1+(s.u(z) if z else 0)
    def se(s):
        v=s.ue(); return (v+1)//2 if v&1 else -(v//2)
def unesc(b):
    o=bytearray(); i=0
    while i<len(b):
        if b[i]==0 and i+2<len(b) and b[i+1]==0 and b[i+2]==3:
            o+=b[i:i+2]; i+=3
        else: o.append(b[i]); i+=1
    return bytes(o)
def nals(b):
    out=[]; i=0
    while True:
        j=b.find(b'\x00\x00\x01', i)
        if j<0: break
        st=j+3
        k=b.find(b'\x00\x00\x01', st); k=len(b) if k<0 else k
        out.append((b[st]&0x1f, st, k, b[st:k]))
        i=k
    return out
def parse_sps(d):
    r=R(unesc(d[1:]))
    prof=r.u(8); flags=r.u(8); lvl=r.u(8); sid=r.ue()
    out=dict(profile=prof, flags=hex(flags), level=lvl, sps_id=sid)
    if prof in (100,110,122,244,44,83,86,118,128,138,139,134,135,83):
        out['chroma']=r.ue()
        if out['chroma']==3: r.u(1)
        out['bitdepth_luma']=r.ue(); out['bitdepth_chroma']=r.ue(); r.u(1); out['seq_scaling']=r.u(1)
    out['l2fnm4']=r.ue(); out['poct']=r.ue()
    if out['poct']==0: out['poclsb']=r.ue()
    out['max_refs']=r.ue(); out['gaps']=r.u(1); out['w_mbs']=r.ue()+1; out['h_map']=r.ue()+1
    out['frame_mbs_only']=r.u(1); out['direct8x8']=r.u(1); crop=r.u(1)
    if crop: out['crop']=[r.ue() for _ in range(4)]
    return out
def parse_pps(d):
    r=R(unesc(d[1:])); return dict(pps_id=r.ue(), sps_id=r.ue(), entropy=r.u(1), bottom_field=r.u(1), num_slice_groups_minus1=r.ue())
def parse_slice(d, svc=False):
    body=d[1:]
    ext=body[:3] if svc else b''
    r=R(unesc(body[3:] if svc else body)); o=dict(first_mb=r.ue(), slice_type=r.ue(), pps_id=r.ue())
    if svc: o['nal20_ext']=ext.hex()
    return o
for f in sys.argv[1:]:
    b=open(f,'rb').read()
    print('==', f, len(b), 'bytes')
    for t,st,k,raw in nals(b):
        print(' NAL type', t, 'hdr', hex(raw[0]), 'len', k-st)
        if t==7: print('   SPS', parse_sps(raw))
        elif t==15: print('   SUBSET SPS', parse_sps(raw), ' (profile 83: 3-byte ext hdr)')
        elif t==8: print('   PPS', parse_pps(raw))
        elif t in (5,20):
            print('   SLICE', parse_slice(raw, svc=(t==20)))
