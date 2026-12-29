package com.github.unidbg.ios;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import org.apache.commons.io.IOUtils;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.Collections;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static org.junit.Assert.assertEquals;

/**
 * Requests by HTTP and HTTPS, with NSURLConnection and NSURLSession. The functions are in src/test/native/connection.m.
 */
public class ConnectionTest extends AbstractNativeTest {

    private static final char[] PASSWORD = "unidbg".toCharArray();

    private final ExecutorService executor = Executors.newCachedThreadPool();
    private HttpServer server;
    private HttpsServer secureServer;
    private volatile String suite; // the only one that the server takes, null for those that Java does
    private final Set<String> clients = ConcurrentHashMap.newKeySet(); // what the headers of the requests say of it

    public ConnectionTest() {
        super("libconnection.dylib");
    }

    @Before
    public void startServers() throws Exception {
        InetSocketAddress address = new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0);
        server = HttpServer.create(address, 0);
        secureServer = HttpsServer.create(address, 0);
        secureServer.setHttpsConfigurator(new HttpsConfigurator(createContext()) {
            @Override
            public void configure(HttpsParameters params) {
                SSLParameters parameters = getSSLContext().getDefaultSSLParameters();
                if (suite != null) {
                    parameters.setCipherSuites(new String[]{suite});
                }
                params.setSSLParameters(parameters);
            }
        });
        for (HttpServer each : new HttpServer[]{server, secureServer}) {
            each.setExecutor(executor);
            each.createContext("/", this::answer);
            each.start();
        }
    }

    @After
    public void stopServers() {
        server.stop(0);
        secureServer.stop(0);
        executor.shutdown();
    }

    private static SSLContext createContext() throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream input = ConnectionTest.class.getResourceAsStream("/https.p12")) {
            store.load(input, PASSWORD);
        }
        KeyManagerFactory factory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        factory.init(store, PASSWORD);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(factory.getKeyManagers(), null, null);
        return context;
    }

    private void answer(HttpExchange exchange) throws IOException {
        clients.add(exchange.getRequestHeaders().getFirst("User-Agent") + " " + exchange.getRequestHeaders().getFirst("Accept-Language"));
        byte[] body = IOUtils.toByteArray(exchange.getRequestBody());
        exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
        switch (exchange.getRequestURI().getPath()) {
            case "/text":
                send(exchange, 200, "some text");
                break;
            case "/echo":
                exchange.getResponseHeaders().set("X-Method", exchange.getRequestMethod());
                exchange.getResponseHeaders().set("X-Test", String.valueOf(exchange.getRequestHeaders().getFirst("X-Test")));
                send(exchange, 200, body);
                break;
            case "/redirect":
                exchange.getResponseHeaders().set("Location", "/text");
                send(exchange, 302, "");
                break;
            case "/cookie": {
                String cookie = exchange.getRequestHeaders().getFirst("Cookie");
                exchange.getResponseHeaders().set("Set-Cookie", "name=value; Path=/");
                send(exchange, 200, cookie == null ? "none" : cookie);
                break;
            }
            default:
                send(exchange, 404, "nothing here");
                break;
        }
    }

    private static void send(HttpExchange exchange, int status, String text) throws IOException {
        send(exchange, status, text.getBytes(StandardCharsets.UTF_8));
    }

    private static void send(HttpExchange exchange, int status, byte[] body) throws IOException {
        exchange.sendResponseHeaders(status, body.length == 0 ? -1 : body.length);
        exchange.getResponseBody().write(body);
        exchange.close();
    }

    @Test
    public void requests() throws IOException {
        arguments = new Object[]{server.getAddress().getPort()};
        check("connection_requests");
        assertEquals(Collections.singleton("libconnection.dylib (unknown version) CFNetwork/672.1.15 Darwin/14.0.0 en-us"), clients);
    }

    @Test
    public void requestsOfNewerSystem() throws IOException {
        systemVersion = "17.4.1";
        arguments = new Object[]{server.getAddress().getPort()};
        check("connection_requests");
        assertEquals(Collections.singleton("libconnection.dylib (unknown version) CFNetwork/1494.0.7 Darwin/23.4.0 en-US,en;q=0.9"), clients);
    }

    @Test
    public void secureRequests() throws IOException {
        arguments = new Object[]{secureServer.getAddress().getPort()};
        check("connection_secure");
    }

    /**
     * Many servers know no other suites than these with TLS 1.2, which iOS 7.1 did not have.
     */
    @Test
    public void aesGcm() throws IOException {
        for (String name : new String[]{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"}) {
            suite = name;
            secureRequests();
        }
    }

    @Test
    public void sessions() throws IOException {
        arguments = new Object[]{server.getAddress().getPort(), secureServer.getAddress().getPort()};
        check("connection_sessions");
    }

}
