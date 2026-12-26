import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

// Java colour service: answers every GET with {lang, color, host}.
// Uses only the JDK's built-in HTTP server, so there are no dependencies to pin.
public final class Hue {
    private static final String COLOR = "#E76F00";

    public static void main(String[] args) throws IOException {
        String host = hostname();
        String body = "{\"lang\":\"java\",\"color\":\"" + COLOR + "\",\"host\":\"" + host + "\"}";
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);

        HttpServer server = HttpServer.create(new InetSocketAddress(8080), 0);
        server.createContext("/", exchange -> {
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        });
        server.start();
        System.out.println("java hue listening on :8080");
    }

    private static String hostname() {
        try {
            return InetAddress.getLocalHost().getHostName();
        } catch (IOException e) {
            return "unknown";
        }
    }
}
