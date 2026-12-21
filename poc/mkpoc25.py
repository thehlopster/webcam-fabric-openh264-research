import bits

# dep-0 variant: base IDR slice (pps 0 -> SPS 0, 16x4 MBs = 256x64) plus a
# type-20 ext slice at dependency 0 with no_inter_layer_pred_flag=1 using the
# SAME pps 0, whose SPS resolves through sSubsetSpsBuffer[0] (16x32 MBs).  Same
# pps id + same dep -> no AU boundary, so the AU/picture keeps the base geometry
# while the ext slice reconstructs against the 16x32 map (first_mb 511).
src = open('t2.264','rb').read()
ns=[]; i=0
while i < len(src):
    st = 4 if src[i+3]==1 else 3
    j = src.find(b'\x00\x00\x01', i+st)
    if j<0: j=len(src)
    ns.append((src[i+st]&0x1f, src[i+st+1:j]))
    i=j
sps_raw, pps_raw, idr_raw = bits.unesc(ns[0][1]), bits.unesc(ns[1][1]), bits.unesc(ns[2][1])

out = bytearray()
out += b'\x00\x00\x00\x01' + bytes([0x67]) + bits.esc(sps_raw)
out += b'\x00\x00\x00\x01' + bytes([0x68]) + bits.esc(pps_raw)

# subset SPS id 0: profile 83, 16x32, slice_header_restriction_flag=1
w = bits.W()
w.u(83,8); w.u(0xC0,8); w.u(10,8)
w.ue(0); w.ue(1); w.ue(0); w.ue(0)
w.u(0,1); w.u(0,1)
w.ue(11); w.ue(2); w.ue(2); w.u(1,1)
w.ue(15); w.ue(31)
w.u(1,1); w.u(0,1); w.u(0,1); w.u(0,1)
w.u(0,1); w.u(0,2); w.u(0,1); w.u(1,2); w.u(0,1); w.u(1,1); w.u(0,1)
rbsp = w.bytes()
rbsp += b'\x80'
out += b'\x00\x00\x00\x01' + bytes([0x6F]) + bits.esc(rbsp)

# base IDR verbatim (pps 0, first_mb 0, covers the 16x4 frame)
out += b'\x00\x00\x00\x01' + bytes([0x65]) + bits.esc(idr_raw)

# ext slice, dependency 0, noILP=1, first_mb 511 (x=15 y=31 in the 16x32 map)
h = bits.W()
h.ue(511)    # first_mb_in_slice
h.ue(2)      # slice_type I
h.ue(0)      # pps_id 0 (subset sps via ext flag)
h.u(0,15)    # frame_num
h.ue(1)      # idr_pic_id
h.u(0,1); h.u(0,1)   # no_output_of_prior_pics, long_term_reference
h.se(-4)     # slice_qp_delta
h.ue(0); h.se(0); h.se(0)  # deblocking

for _ in range(1):                # MB 511
    h.ue(0)                       # mb_type = I_NxN
    for _ in range(16):
        h.u(1,1)                  # prev_intra4x4_pred_mode_flag
    h.ue(0)                       # intra_chroma_pred_mode = DC
    h.ue(3)                       # cbp code 3 -> 0 (no residual)
h.bits.append(1)
while len(h.bits) % 8: h.bits.append(0)
erb = h.bytes()

ext = bytes([0x40, 0x80, 0x04])    # idr, noILP=1, dep=0, q=0
out += b'\x00\x00\x00\x01' + bytes([0x74]) + ext + bits.esc(erb)

open('svc25.264','wb').write(bytes(out))
print(len(out))
