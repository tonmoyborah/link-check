package in.linkcheck.app;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

public final class PipelineProbe {
    public static void main(String[] args) throws Exception {
        String evidence = new String(Files.readAllBytes(Paths.get(args[2])), StandardCharsets.UTF_8);
        Checker.Result result = Investigator.assess(args[0], args[1], evidence, Boolean.parseBoolean(args[3]));
        System.out.println(result.level);
    }
}
