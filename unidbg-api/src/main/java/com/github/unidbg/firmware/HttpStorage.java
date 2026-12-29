package com.github.unidbg.firmware;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.DataInputStream;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.ByteBuffer;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * A file on a server that gives parts of it.
 */
public final class HttpStorage implements Storage {

    private static final Logger log = LoggerFactory.getLogger(HttpStorage.class);

    private static final int BLOCK_SIZE = 2 << 20;
    private static final int PARALLEL = 8; // a server needs seconds to begin with what nobody has asked for lately
    private static final int CACHED_BLOCKS = 2 * PARALLEL;
    private static final int TIMEOUT_MILLIS = 30_000;
    private static final int ATTEMPTS = 5;

    private final URL url;
    private final long length;

    private final ExecutorService executor = Executors.newFixedThreadPool(PARALLEL, task -> {
        Thread thread = new Thread(task, "download");
        thread.setDaemon(true);
        return thread;
    });
    private final Map<Long, Future<byte[]>> blocks = new LinkedHashMap<Long, Future<byte[]>>(16, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<Long, Future<byte[]>> eldest) {
            return size() > CACHED_BLOCKS;
        }
    };
    private long lastBlock;

    public HttpStorage(URL url) throws IOException {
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
        ByteBuffer buffer = ByteBuffer.allocate(length);
        while (buffer.hasRemaining()) {
            long next = position + buffer.position();
            byte[] block = getBlock(next / BLOCK_SIZE);
            int start = (int) (next % BLOCK_SIZE);
            buffer.put(block, start, Math.min(buffer.remaining(), block.length - start));
        }
        buffer.flip();
        return buffer;
    }

    private byte[] getBlock(long index) throws IOException {
        Future<byte[]> block = request(index);
        if (index == lastBlock + 1) {
            for (int i = 1; i < PARALLEL && (index + i) * BLOCK_SIZE < length; i++) {
                request(index + i);
            }
        }
        lastBlock = index;
        try {
            return block.get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted", e);
        } catch (ExecutionException e) {
            throw new IOException("Read block " + index + " of " + url, e.getCause());
        }
    }

    private Future<byte[]> request(long index) {
        return blocks.computeIfAbsent(index, key -> {
            long position = index * BLOCK_SIZE;
            return executor.submit(() -> fetch(position, (int) Math.min(BLOCK_SIZE, length - position)));
        });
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
        executor.shutdownNow();
    }

    @Override
    public String toString() {
        return url.toString();
    }

}
