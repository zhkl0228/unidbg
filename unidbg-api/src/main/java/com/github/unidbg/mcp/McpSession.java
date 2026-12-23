package com.github.unidbg.mcp;

import com.alibaba.fastjson.JSONObject;
import com.sun.net.httpserver.HttpExchange;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

public class McpSession {

    private static final Logger log = LoggerFactory.getLogger(McpSession.class);

    private final String sessionId;
    private volatile OutputStream sseOutput;
    private volatile boolean closed;

    public McpSession() {
        this.sessionId = UUID.randomUUID().toString();
    }

    public String getSessionId() {
        return sessionId;
    }

    public void attachSseStream(HttpExchange exchange) throws IOException {
        exchange.getResponseHeaders().set("Content-Type", "text/event-stream");
        exchange.getResponseHeaders().set("Cache-Control", "no-cache");
        exchange.getResponseHeaders().set("Connection", "keep-alive");
        exchange.sendResponseHeaders(200, 0);
        this.sseOutput = exchange.getResponseBody();
        this.closed = false;
    }

    public void sendEndpointEvent(String path) {
        sendSseEvent("endpoint", path + "?sessionId=" + sessionId);
    }

    public void sendJsonRpcResponse(JSONObject response) {
        sendSseEvent("message", response.toJSONString());
    }

    public void sendNotification(JSONObject notification) {
        sendSseEvent("message", notification.toJSONString());
    }

    /**
     * An SSE comment, which clients ignore: writing it finds out a client gone, and closes the session.
     */
    public void sendKeepAlive() {
        write(": keep-alive\n\n");
    }

    private void sendSseEvent(String event, String data) {
        write("event: " + event + "\ndata: " + data + "\n\n");
    }

    private synchronized void write(String payload) {
        if (closed || sseOutput == null) {
            return;
        }
        try {
            sseOutput.write(payload.getBytes(StandardCharsets.UTF_8));
            sseOutput.flush();
        } catch (IOException e) {
            log.debug("SSE write failed, closing session {}", sessionId, e);
            close();
        }
    }

    public synchronized void close() {
        if (closed) {
            return;
        }
        closed = true;
        if (sseOutput != null) {
            try {
                sseOutput.close();
            } catch (IOException ignored) {
            }
            sseOutput = null;
        }
    }

    public boolean isClosed() {
        return closed;
    }
}
