package wc.atk;

import net.fabricmc.api.ClientModInitializer;
import ru.dimaskama.webcam.client.net.WebcamClient;
import ru.dimaskama.webcam.net.NalUnit;
import ru.dimaskama.webcam.net.packet.VideoC2SPacket;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;

/**
 * Attacker helper mod with a packet queue.
 *
 * Polls <gameDir>/atk.queue every 150 ms. Each non-empty, non-# line is one packet:
 *     <seq|auto> <path-to-264> [delay_ms-after]
 * Lines are sent in order through WebcamClient.send(new VideoC2SPacket(new NalUnit(seq, bytes))).
 * "auto" picks the next sequence number (starting at 1, incremented for each "auto" line).
 * A completed queue file is renamed to atk.queue.done; failures are appended to atk.queue.err.
 */
public class AtkMod implements ClientModInitializer {
    private static final String QUEUE = "atk.queue";
    private static final String DONE = "atk.queue.done";
    private static final String ERR = "atk.queue.err";
    private static int autoSeq = 1;

    @Override
    public void onInitializeClient() {
        Thread t = new Thread(AtkMod::watch, "wc-atk");
        t.setDaemon(true);
        t.start();
        System.out.println("[WC-ATK] queue watcher thread started");
    }

    private static void watch() {
        while (true) {
            try {
                Thread.sleep(150);
                File q = new File(QUEUE);
                if (!q.isFile()) continue;
                List<String> lines = Files.readAllLines(q.toPath(), StandardCharsets.UTF_8);
                WebcamClient c = WebcamClient.getInstance();
                if (c == null || !c.isAuthenticated()) {
                    System.out.println("[WC-ATK] not authenticated yet, waiting for queue " + q.getPath());
                    continue;
                }
                System.out.println("[WC-ATK] processing queue with " + lines.size() + " lines, authenticated as " + c.getPlayerUuid());
                for (String raw : lines) {
                    String line = raw.trim();
                    if (line.isEmpty() || line.startsWith("#")) continue;
                    String[] p = line.split("\\s+");
                    if (p.length < 2) {
                        System.out.println("[WC-ATK] bad line: " + line);
                        continue;
                    }
                    int seq;
                    if (p[0].equalsIgnoreCase("auto")) {
                        seq = autoSeq++;
                    } else {
                        seq = Integer.parseInt(p[0]);
                    }
                    String path = p[1];
                    int delay = p.length > 2 ? Integer.parseInt(p[2]) : 0;
                    byte[] payload = Files.readAllBytes(Path.of(path));
                    System.out.println("[WC-ATK] sending seq=" + seq + " len=" + payload.length + " path=" + path + " delayAfter=" + delay
                            + " via " + c.getServerAddress());
                    c.send(new VideoC2SPacket(new NalUnit(seq, payload)));
                    System.out.println("[WC-ATK] sent seq=" + seq + " len=" + payload.length);
                    if (delay > 0) Thread.sleep(delay);
                }
                Files.move(q.toPath(), new File(DONE).toPath(), StandardCopyOption.REPLACE_EXISTING);
                System.out.println("[WC-ATK] queue done");
            } catch (Throwable e) {
                System.out.println("[WC-ATK] ERROR " + e);
                try {
                    File q = new File(QUEUE);
                    if (q.isFile()) Files.move(q.toPath(), new File(ERR).toPath(), StandardCopyOption.REPLACE_EXISTING);
                } catch (Throwable ignore) {}
            }
        }
    }
}
