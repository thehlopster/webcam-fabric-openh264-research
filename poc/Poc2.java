import ru.dimaskama.javah264.DecodeResult;
import ru.dimaskama.javah264.H264Decoder;
import java.nio.file.Files;
import java.nio.file.Path;

public class Poc2 {
    public static void main(String[] args) throws Exception {
        byte[] data = Files.readAllBytes(Path.of(args[0]));
        H264Decoder d = H264Decoder.builder().flushBehavior(H264Decoder.FlushBehavior.NoFlush).build();
        DecodeResult r = d.decodeRGBA(data);
        System.out.println("decode -> " + (r == null ? "null" : (r.getWidth() + "x" + r.getHeight() + " ts=" + r.getTimestamp() + " len=" + r.getImage().length)));
        DecodeResult r2 = d.decodeRGBA(data);
        System.out.println("decode2 -> " + (r2 == null ? "null" : (r2.getWidth() + "x" + r2.getHeight())));
        d.close();
    }
}
