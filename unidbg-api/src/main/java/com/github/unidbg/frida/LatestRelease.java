package com.github.unidbg.frida;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.UnidbgHome;
import org.apache.commons.io.IOUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

/**
 * Where the newest release is of a part of Frida. Its project is asked once a day, and without a network it is the release of the last
 * time.
 */
enum LatestRelease {

    /**
     * The page of the release, whose name is the version.
     */
    GADGET("https://github.com/frida/frida/releases/latest") {
        @Override
        String ask(HttpURLConnection connection) throws IOException {
            connection.setInstanceFollowRedirects(false);
            check(connection, HttpURLConnection.HTTP_MOVED_TEMP);
            return connection.getHeaderField("Location");
        }
    },

    /**
     * The package for Python, which is an archive.
     */
    TOOLS("https://pypi.org/pypi/frida-tools/json") {
        @Override
        String ask(HttpURLConnection connection) throws IOException {
            check(connection, HttpURLConnection.HTTP_OK);
            try (InputStream in = connection.getInputStream()) {
                JSONArray files = JSON.parseObject(IOUtils.toString(in, StandardCharsets.UTF_8)).getJSONArray("urls");
                return files.stream().map(file -> (JSONObject) file).filter(file -> "bdist_wheel".equals(file.getString("packagetype"))).findFirst()
                        .orElseThrow(() -> new IOException("No wheel among " + files)).getString("url");
            }
        }
    };

    private static final Logger log = LoggerFactory.getLogger(LatestRelease.class);

    private static final int TIMEOUT_MILLIS = 10_000;

    private final String url;

    LatestRelease(String url) {
        this.url = url;
    }

    abstract String ask(HttpURLConnection connection) throws IOException;

    private static void check(HttpURLConnection connection, int expected) throws IOException {
        if (connection.getResponseCode() != expected) {
            throw new IOException(connection.getResponseCode() + " " + connection.getResponseMessage() + " from " + connection.getURL() + ": " + connection.getHeaderFields());
        }
    }

    /**
     * @return the URL of the release
     */
    String getUrl() {
        Path file = UnidbgHome.getDirectory().toPath().resolve("frida/" + name().toLowerCase(Locale.ROOT) + ".latest");
        try {
            boolean known = Files.exists(file);
            if (known && System.currentTimeMillis() - Files.getLastModifiedTime(file).toMillis() < TimeUnit.DAYS.toMillis(1)) {
                return read(file);
            }
            try {
                String latest = ask();
                write(file, latest);
                return latest;
            } catch (IOException e) {
                if (!known) {
                    throw e;
                }
                String last = read(file);
                log.warn("Ask {} for the latest release failed, so it is the one of the last time: {}", url, last, e);
                return last;
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Find the latest release of Frida at " + url, e);
        }
    }

    private String ask() throws IOException {
        HttpURLConnection connection = (HttpURLConnection) new URL(url).openConnection();
        connection.setConnectTimeout(TIMEOUT_MILLIS);
        connection.setReadTimeout(TIMEOUT_MILLIS);
        try {
            return ask(connection);
        } finally {
            connection.disconnect();
        }
    }

    private static String read(Path file) throws IOException {
        return new String(Files.readAllBytes(file), StandardCharsets.UTF_8);
    }

    /**
     * Another process may read it at the time.
     */
    private static void write(Path file, String latest) throws IOException {
        Files.createDirectories(file.getParent());
        Path part = Files.createTempFile(file.getParent(), "latest", null);
        Files.write(part, latest.getBytes(StandardCharsets.UTF_8));
        Files.move(part, file, StandardCopyOption.REPLACE_EXISTING);
    }

}
