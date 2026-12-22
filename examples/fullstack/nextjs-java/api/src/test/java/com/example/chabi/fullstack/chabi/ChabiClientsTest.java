package com.example.chabi.fullstack.chabi;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import com.example.chabi.fullstack.Config;
import org.junit.jupiter.api.Test;

/** Which client CHABI_TRANSPORT selects, and that the GraphQL documents are CONTRACT.md's. */
class ChabiClientsTest {

    static Config config(String transport) {
        return Config.from(Map.of("CHABI_CLIENT_ID", "id", "CHABI_CLIENT_SECRET", "secret-" + System.nanoTime(),
                "SESSION_SECRET", "x".repeat(48), "CHABI_TRANSPORT", transport));
    }

    @Test
    void theTransportPicksTheClient() {
        assertThat(ChabiClients.create(config("rest")).name()).isEqualTo("rest");
        assertThat(ChabiClients.create(config("graphql")).name()).isEqualTo("graphql");
        assertThat(ChabiClients.create(config("grpc")).name()).isEqualTo("grpc");
    }

    @Test
    void theDocumentsAreTheOnesInTheContract() throws IOException {
        String contract = Files.readString(Path.of("../../CONTRACT.md"));
        Matcher m = Pattern.compile("```graphql\n(.*?)```", Pattern.DOTALL).matcher(contract);
        List<String> documents = new ArrayList<>();
        while (m.find()) {
            documents.add(m.group(1).strip());
        }
        assertThat(documents).hasSize(12);
        List<String> mine = new ArrayList<>();
        try (Stream<Path> files = Files.list(Path.of("src/main/resources/graphql"))) {
            for (Path p : files.toList()) {
                mine.add(Files.readString(p).strip());
            }
        }
        assertThat(mine).containsExactlyInAnyOrderElementsOf(documents);
    }
}
