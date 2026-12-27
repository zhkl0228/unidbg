package com.github.unidbg.ios.firmware;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.DataInputStream;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.ByteBuffer;
import java.util.concurrent.TimeUnit;

/**
 * A file on a server that gives parts of it.
 */
final class HttpStorage implements Storage {

    private static final Logger log = LoggerFactory.getLogger(HttpStorage.class);

    private static final int READ_AHEAD = 8 << 20;
    private static final int TIMEOUT_MILLIS = 30_000;
    private static final int ATTEMPTS = 5;

    private final URL url;
    private final long length;

    private ByteBuffer window = ByteBuffer.allocate(0); // what was read last
    private long windowPosition;

    HttpStorage(URL url) throws IOException {
        this.url = url;
        HttpURLConnection connection = connect();
        connection.setRequestMethod("HEAD");
        this.length = connection.getContentLengthLong();
        check(connection, HttpURLConnection.HTTP_OK);
    }

    private HttpURLConnection connect() throws IOException {
        HttpURLConnection connection = (HttpURLConnection) url.openConnection();
        connection.setConnectTimeout(TIMEOUT_MILLIS);
        connection.setReadTimeout(TIMEOUT_MILLIS);
        return connection;
    }

    private void check(HttpURLConnection connection, int expected) throws IOException {
        if (connection.getResponseCode() != expected) {
            throw new IOException(connection.getResponseCode() + " " + connection.getResponseMessage() + " for " + connection.getRequestProperty("Range") + " of " + url + ": " + connection.getHeaderFields());
        }
    }

    @Override
    public long getLength() {
        return length;
    }

    @Override
    public ByteBuffer read(long position, int length) throws IOException {
        long end = windowPosition + window.capacity();
        if (position < windowPosition || position + length > end) {
            boolean ahead = position >= windowPosition && position <= end; // it goes on where the last one was
            window = ByteBuffer.wrap(fetch(position, ahead ? (int) Math.min(Math.max(length, READ_AHEAD), this.length - position) : length));
            windowPosition = position;
        }
        byte[] data = new byte[length];
        window.position((int) (position - windowPosition));
        window.get(data);
        return ByteBuffer.wrap(data);
    }

    private byte[] fetch(long position, int length) throws IOException {
        for (int attempt = 1; ; attempt++) {
            try {
                return fetchOnce(position, length);
            } catch (IOException e) {
                if (attempt == ATTEMPTS) {
                    throw e;
                }
                log.warn("Read {} bytes at {} of {} again", length, position, url, e);
            }
            try {
                TimeUnit.SECONDS.sleep(attempt);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("Interrupted", e);
            }
        }
    }

    private byte[] fetchOnce(long position, int length) throws IOException {
        HttpURLConnection connection = connect();
        connection.setRequestProperty("Range", "bytes=" + position + "-" + (position + length - 1));
        check(connection, HttpURLConnection.HTTP_PARTIAL);
        byte[] data = new byte[length];
        try (DataInputStream in = new DataInputStream(connection.getInputStream())) {
            in.readFully(data);
        }
        return data;
    }

    @Override
    public void close() {
    }

    @Override
    public String toString() {
        return url.toString();
    }

}
