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
    def align(s):
        r=s.p&7
        if r: s.u(8-r)
class W:
    def __init__(s): s.bits=[]
    def u(s,v,n):
        for i in range(n-1,-1,-1): s.bits.append((v>>i)&1)
    def ue(s,v):
        v+=1; n=v.bit_length()-1
        s.bits += [0]*n
        s.u(v,n+1)
    def se(s,v): s.ue(2*v-1 if v>0 else -2*v)
    def align(s):
        while len(s.bits)%8: s.bits.append(0)
    def bytes(s):
        s.align(); return bytes(int(''.join(map(str,s.bits[i:i+8])),2) for i in range(0,len(s.bits),8))
def unesc(b):
    o=bytearray(); i=0
    while i<len(b):
        if b[i]==0 and i+2<len(b) and b[i+1]==0 and b[i+2]==3:
            o+=b[i:i+2]; i+=3
        else: o.append(b[i]); i+=1
    return bytes(o)
def esc(b):
    o=bytearray(); z=0
    for x in b:
        if z>=2 and x<=3: o.append(3); z=0
        o.append(x); z = z+1 if x==0 else 0
    return bytes(o)
