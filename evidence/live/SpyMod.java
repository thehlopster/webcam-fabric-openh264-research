package wc.spy;

import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.Structure;
import net.fabricmc.api.ClientModInitializer;
import ru.dimaskama.javah264.H264Decoder;
import ru.dimaskama.webcam.client.DisplayingVideo;
import ru.dimaskama.webcam.client.DisplayingVideoManager;

import java.io.File;
import java.io.FileOutputStream;
import java.io.PrintStream;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * EXPL-11 victim-side spy (webcam-fabric 4.4.1). Read-only observation of decoder internals.
 *   SPY_STARTED
 *   STATE  - per distinct pointer chain: dec pdec pd0 pd1 pd2 pbuf0 dq ctx box, deltas, module bases
 *   DQ     - per change of decode state: iMbW iMbH pLumaQp lqSpan/lqOk dims, pDec hpx/wpx/idx
 *   PIC    - per change of picture pool: cap cur, per picture pd0 pd1-pd0 wpx hpx imb tags
 *   SLOT   - per change of ctx+325576..+326200 fnptr block (qwords)
 */
public class SpyMod implements ClientModInitializer {
    public static class MBI extends Structure {
        public long BaseAddress, AllocationBase;
        public int AllocationProtect, __alignment1;
        public long RegionSize;
        public int State, Protect, Type, __alignment2;
        protected List<String> getFieldOrder() {
            return Arrays.asList("BaseAddress", "AllocationBase", "AllocationProtect", "__alignment1",
                    "RegionSize", "State", "Protect", "Type", "__alignment2");
        }
    }

    public interface K32 extends Library {
        long GetModuleHandleA(String name);
        long VirtualQuery(long addr, MBI mbi, int len);
    }

    static K32 k32;
    static PrintStream out;
    static String lastStateSig = "", lastDqSig = "", lastPicSig = "", lastSlotSig = "";
    static int picCount = 0, dqCount = 0;

    static long rd(long a) { return new Pointer(a).getLong(0); }
    static int ri(long a) { return new Pointer(a).getInt(0); }

    static synchronized void log(String s) { out.println(s); out.flush(); }

    static MBI query(long addr) {
        MBI m = new MBI();
        if (k32.VirtualQuery(addr, m, m.size()) == 0) return null;
        return m;
    }

    static boolean rdbl(MBI m) {
        return m != null && m.State == 0x1000 && (m.Protect & 0x100) == 0 && (m.Protect & 1) == 0 && m.Protect != 0;
    }

    static boolean readable(long addr, long len) {
        if (addr == 0) return false;
        MBI m = query(addr);
        if (!rdbl(m)) return false;
        return addr >= m.BaseAddress && addr + len <= m.BaseAddress + m.RegionSize;
    }

    static long readableSpan(long addr, long cap) {
        long span = 0;
        long p = addr & ~0xfffL;
        while (p < addr + cap) {
            MBI m = query(p);
            if (!rdbl(m)) break;
            long end = m.BaseAddress + m.RegionSize;
            if (end <= addr + span) break;
            span = end - addr;
            p = end;
        }
        return Math.min(span, cap);
    }

    static String hex(long v) { return Long.toHexString(v); }

    static String ascii(byte[] b, int off, int len) {
        return new String(b, off, len, StandardCharsets.ISO_8859_1).replaceAll("[^ -~]", ".");
    }

    static String tag(long addr, int len) {
        try {
            if (addr == 0 || !readable(addr, len)) return "unreadable";
            return ascii(new Pointer(addr).getByteArray(0, len), 0, len);
        } catch (Throwable t) { return "err"; }
    }

    static String mods() {
        String[] names = {"javah264.dll", "kernel32.dll", "ucrtbase.dll", "ntdll.dll", "vcruntime140.dll"};
        StringBuilder sb = new StringBuilder();
        for (String n : names) sb.append(' ').append(n.replace(".dll", "")).append('=').append(hex(k32.GetModuleHandleA(n)));
        return sb.toString();
    }

    static String lastMapSig = "";
    static int errCount = 0;

    static void poll() throws Exception {
        Field uf = DisplayingVideoManager.class.getDeclaredField("uuidToVideo");
        uf.setAccessible(true);
        Map<?, ?> map = (Map<?, ?>) uf.get(DisplayingVideoManager.INSTANCE);
        String msig = map == null ? "null" : "" + map.size();
        if (!msig.equals(lastMapSig)) { lastMapSig = msig; log("MAP t=" + System.currentTimeMillis() + " size=" + msig); }
        if (map == null || map.isEmpty()) return;
        Field df = DisplayingVideo.class.getDeclaredField("decoder");
        df.setAccessible(true);
        Field pf = H264Decoder.class.getDeclaredField("pointer");
        pf.setAccessible(true);
        for (Map.Entry<?, ?> e : map.entrySet()) {
            Object dv = e.getValue();
            if (dv == null) continue;
            H264Decoder d = (H264Decoder) df.get(dv);
            if (d == null) continue;
            long box = pf.getLong(d);
            if (box == 0 || !readable(box, 0x100)) continue;
            long dec = rd(box + 0x80);
            if (dec == 0 || !readable(dec, 0x40)) continue;
            long thr = rd(dec + 0x38);
            if (thr == 0 || !readable(thr, 64)) continue;
            long ctx = rd(thr + 56);
            if (ctx == 0 || !readable(ctx, 251504)) continue;
            long dq = rd(ctx + 251496);
            if (dq == 0 || !readable(dq, 5396)) continue;
            long pdec = rd(dq + 5392);
            if (pdec == 0 || !readable(pdec, 0x200)) continue;
            long pd0 = rd(pdec + 32), pd1 = rd(pdec + 40), pd2 = rd(pdec + 48), pbuf0 = rd(pdec + 0);

            String stsig = ctx + ":" + pdec + ":" + pd0 + ":" + pbuf0;
            if (!stsig.equals(lastStateSig)) {
                lastStateSig = stsig;
                log(String.format("STATE t=%d dec=%x pdec=%x pd0=%x pd1=%x pd2=%x pbuf0=%x dq=%x ctx=%x box=%x "
                                + "ctx-pd0=%d dq-pd0=%d pdec-pd0=%d pbuf0-pd0=%d pd1-pd0=%d pd2-pd0=%d dec-pd0=%d box-pd0=%d %s",
                        System.currentTimeMillis(), dec, pdec, pd0, pd1, pd2, pbuf0, dq, ctx, box,
                        ctx - pd0, dq - pd0, pdec - pd0, pbuf0 - pd0, pd1 - pd0, pd2 - pd0, dec - pd0, box - pd0, mods()));
            }
            long iMbW = ri(dq + 5316), iMbH = ri(dq + 5320);
            long pLq = rd(dq + 5144), pScaled = rd(dq + 5224);
            int hpx = ri(pdec + 92), wpx = ri(pdec + 88);
            String dqSig = dq + ":" + iMbW + ":" + iMbH + ":" + pLq + ":" + pdec + ":" + hpx + ":" + wpx;
            if (!dqSig.equals(lastDqSig)) {
                lastDqSig = dqSig;
                long need = (iMbW > 0 && iMbW < 1024 && iMbH > 0 && iMbH < 4096) ? iMbW * iMbH : 8688;
                long span = pLq != 0 ? readableSpan(pLq, 8688) : 0;
                int lqSz = (pLq != 0 && readable(pLq - 16, 16)) ? ri(pLq - 12) : -1;
                long lqBuf = (pLq != 0 && readable(pLq - 16, 16)) ? rd(pLq - 8) : 0;
                int scSz = (pScaled != 0 && readable(pScaled - 16, 16)) ? ri(pScaled - 12) : -1;
                log(String.format("DQ n=%d t=%d dq=%x iMbW=%d iMbH=%d pLumaQp=%x pLumaQp-pd0=%d lqSpan=%d lqNeed=%d lqOk=%b "
                                + "lqSz=%d lqBuf=%x lqBufOk=%b pScaled=%x pScaled-pd0=%d scSz=%d pdec=%x pdecHpx=%d pdecWpx=%d pdecIdx=%d",
                        ++dqCount, System.currentTimeMillis(), dq, iMbW, iMbH, pLq, pLq - pd0, span, need, span >= need,
                        lqSz, lqBuf, lqBuf != 0 && (pLq - lqBuf) >= 15 && (pLq - lqBuf) <= 27,
                        pScaled, pScaled - pd0, scSz, pdec, hpx, wpx, ri(pdec + 156)));
            }
            StringBuilder pics = new StringBuilder();
            try {
                long pb = rd(ctx + 251456);
                if (pb != 0 && readable(pb, 16)) {
                    long pp = rd(pb);
                    int cap = ri(pb + 8), cur = ri(pb + 12);
                    pics.append(" cap=").append(cap).append(" cur=").append(cur);
                    for (int i = 0; i < Math.min(cap, 4); i++) {
                        long ppic = rd(pp + 8L * i);
                        if (ppic == 0 || !readable(ppic, 0x200)) { pics.append(" [i=").append(i).append(" null]"); continue; }
                        long p0 = rd(ppic + 32), p1 = rd(ppic + 40), pb0 = rd(ppic + 0);
                        int pbSz = (pb0 != 0 && readable(pb0 - 16, 16)) ? ri(pb0 - 12) : -1;
                        pics.append(String.format(" [i=%d%s pd0=%x pd1-pd0=%d wpx=%d hpx=%d pbufSz=%d L64=%s R00=%s]",
                                i, ppic == pdec ? "*" : "", p0, p1 - p0, ri(ppic + 88), ri(ppic + 92), pbSz,
                                tag(p0 + 20480, 8), tag(p0 + 0, 8)));
                    }
                }
            } catch (Throwable t) { pics.append(" picsErr=").append(t); }
            if (!pics.toString().equals(lastPicSig)) {
                lastPicSig = pics.toString();
                log(String.format("PIC n=%d t=%d pdec=%x%s", ++picCount, System.currentTimeMillis(), pdec, pics));
            }
            if (readable(ctx + 325576, 0x100)) {
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < 16; i++) sb.append(' ').append(hex(rd(ctx + 325576 + 8L * i)));
                String slotsig = sb.toString();
                if (!slotsig.equals(lastSlotSig)) {
                    lastSlotSig = slotsig;
                    log(String.format("SLOT t=%d slot6=%x i16slots=%s ctx+325800=%x ctx+326000=%x ctx+326168=%x",
                            System.currentTimeMillis(), rd(ctx + 325624), slotsig, rd(ctx + 325800), rd(ctx + 326000), rd(ctx + 326168)));
                }
            }
        }
    }

    @Override
    public void onInitializeClient() {
        try {
            k32 = Native.load("kernel32", K32.class);
            out = new PrintStream(new FileOutputStream(new File("spy-" + ProcessHandle.current().pid() + ".log"), true), true, StandardCharsets.UTF_8);
        } catch (Throwable t) {
            t.printStackTrace();
            return;
        }
        Thread t = new Thread(() -> {
            while (true) {
                try { poll(); Thread.sleep(10); }
                catch (Throwable ex) { if (errCount++ < 10) { try { log("POLL_ERR " + ex); } catch (Throwable ignore) { } } try { Thread.sleep(100); } catch (Throwable ignore) { } }
            }
        }, "wc-spy");
        t.setDaemon(true);
        t.start();
        log("SPY_STARTED pid=" + ProcessHandle.current().pid() + mods());
    }
}
