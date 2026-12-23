package com.github.unidbg.mcp;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import com.github.unidbg.Emulator;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.apache.commons.io.IOUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Serves MCP over Streamable HTTP at /mcp, and over the older HTTP+SSE transport at /sse and /message.
 * <p>
 * Tools run on the debugger thread while it is paused: a call queues a command, which the debugger loop runs between
 * the lines it reads from the console. A tool that resumes emulation waits for the stop it leads to, and returns it.
 */
public class McpServer {

    private static final Logger log = LoggerFactory.getLogger(McpServer.class);

    /**
     * Protocol versions this server speaks, oldest first: an initialize asking for one of them gets it, any other
     * gets the latest.
     */
    private static final List<String> PROTOCOL_VERSIONS = Arrays.asList("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25");

    /**
     * Seconds between keep-alive comments on an idle SSE stream: a client gone unseen fails the write, which ends its
     * session, where it would otherwise hold its thread until the next event.
     */
    private static final int SSE_KEEP_ALIVE_SECONDS = 15;

    /**
     * Seconds a tool call waits for its command to finish, or for the stop a resumed emulation comes to, before it
     * returns what it has: clients give up on a call that takes longer.
     */
    static final int WAIT_SECONDS = 20;

    /**
     * Events kept for poll_events besides the stops, which are always kept: a trace beyond it drops its events, and
     * poll_events reports how many.
     */
    private static final int MAX_QUEUED_EVENTS = 10000;

    /**
     * Events one poll_events returns at most, so a trace cannot flood the client.
     */
    static final int MAX_POLLED_EVENTS = 200;

    private final int port;
    private final McpTools mcpTools;
    private final Map<String, McpSession> sessions = new ConcurrentHashMap<>();
    private HttpServer httpServer;
    private ExecutorService executor;

    private final BlockingQueue<JSONObject> eventQueue = new LinkedBlockingQueue<>();
    private final AtomicLong droppedEvents = new AtomicLong();

    private final BlockingQueue<Command> commands = new LinkedBlockingQueue<>();

    /**
     * Guards the fields below and the state of each command, and is notified when a command finishes or a stop is
     * published.
     */
    private final Object stopLock = new Object();
    private volatile boolean accepting;
    private long stopSeq;
    private JSONObject lastStop;

    /**
     * The command the debugger thread is running, which a pause interrupts: only the debugger thread uses it.
     */
    private Command running;

    public McpServer(Emulator<?> emulator, int port) {
        this.port = port;
        this.mcpTools = new McpTools(emulator, this);
    }

    public int getPort() {
        return port;
    }

    public void addCustomTool(String name, String description, String... paramNames) {
        mcpTools.addCustomTool(name, description, paramNames);
    }

    public void start() throws IOException {
        ThreadFactory daemonFactory = r -> {
            Thread t = new Thread(r);
            t.setDaemon(true);
            t.setName("mcp-server");
            return t;
        };
        executor = Executors.newCachedThreadPool(daemonFactory);
        httpServer = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), port), 0);
        httpServer.setExecutor(executor);
        httpServer.createContext("/mcp", this::handleMcp);
        httpServer.createContext("/sse", this::handleSse);
        httpServer.createContext("/message", this::handleMessage);
        httpServer.start();
    }

    public void stop() {
        loopExited();
        for (McpSession session : sessions.values()) {
            session.close();
        }
        sessions.clear();
        if (httpServer != null) {
            httpServer.stop(0);
            httpServer = null;
        }
        if (executor != null) {
            executor.shutdownNow();
            executor = null;
        }
    }

    /**
     * What a tool does on the debugger thread.
     */
    interface Action {
        Outcome run(DebuggerLoop loop) throws Exception;
    }

    /**
     * What an action did: gave its result, or resumed emulation, whose stop the call then waits for.
     */
    static final class Outcome {
        static final Outcome RESUMED = new Outcome(null, true);

        final JSONObject result;
        final boolean resumed;

        private Outcome(JSONObject result, boolean resumed) {
            this.result = result;
            this.resumed = resumed;
        }

        static Outcome of(JSONObject result) {
            return new Outcome(result, false);
        }
    }

    private final class Command {
        final String tool;
        final JSONObject arguments;
        final Action action;

        boolean done;
        boolean resumed;
        JSONObject result;
        long endSeq;
        /**
         * A breakpoint paused the emulation it runs.
         */
        boolean paused;
        /**
         * Its call returned before it finished, so it reports its result as a tool_completed stop.
         */
        boolean detached;

        Command(String tool, JSONObject arguments, Action action) {
            this.tool = tool;
            this.arguments = arguments;
            this.action = action;
        }

        boolean run(DebuggerLoop loop) {
            Outcome outcome;
            try {
                outcome = action.run(loop);
            } catch (Exception e) {
                log.warn("MCP tool {} failed: arguments={}", tool, arguments, e);
                outcome = Outcome.of(McpTools.errorResult(tool + " failed: " + e + "\narguments: " + arguments));
            }
            boolean report;
            synchronized (stopLock) {
                done = true;
                resumed = outcome.resumed;
                result = outcome.result;
                endSeq = stopSeq;
                report = detached && !resumed;
                stopLock.notifyAll();
            }
            if (report) {
                JSONObject event = new JSONObject(true);
                event.put("event", "tool_completed");
                event.put("tool", tool);
                event.put("is_error", result.getBooleanValue("isError"));
                event.put("result", result.getJSONArray("content").getJSONObject(0).getString("text"));
                publishStop(event, false);
            }
            return outcome.resumed;
        }
    }

    /**
     * Queues the action for the debugger thread, and returns its result; for one that resumes emulation, the stop
     * that follows. Returns sooner when a breakpoint pauses the emulation it runs, or after {@link #WAIT_SECONDS}:
     * it then reports its result as a tool_completed stop.
     */
    JSONObject submit(String tool, JSONObject arguments, Action action) throws InterruptedException {
        Command command = new Command(tool, arguments, action);
        synchronized (stopLock) {
            if (!accepting) {
                return McpTools.errorResult("Emulator is running, not paused: only check_connection and poll_events answer now. " +
                        "poll_events waits for the next stop.");
            }
            commands.add(command);
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(WAIT_SECONDS);
            while (true) {
                if (command.done) {
                    if (!command.resumed) {
                        return command.result;
                    }
                    if (stopSeq != command.endSeq) {
                        return stopResult(lastStop);
                    }
                } else if (command.paused) {
                    command.detached = true;
                    return McpTools.textResult("Paused at a breakpoint while " + tool + " runs: " + lastStop.toJSONString() + "\n" +
                            tool + " goes on when execution resumes, and its result then comes as a tool_completed stop." + pendingEventsHint());
                }
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0) {
                    if (command.done) {
                        return McpTools.textResult("Resumed, and still running after " + WAIT_SECONDS + "s: poll_events waits for the next stop." + pendingEventsHint());
                    }
                    command.detached = true;
                    return McpTools.textResult(tool + " still runs after " + WAIT_SECONDS + "s: its result comes as a tool_completed stop, " +
                            "which poll_events waits for." + pendingEventsHint());
                }
                TimeUnit.NANOSECONDS.timedWait(stopLock, remaining);
            }
        }
    }

    private JSONObject stopResult(JSONObject stop) {
        return McpTools.textResult("Stopped: " + stop.toJSONString() + pendingEventsHint());
    }

    private String pendingEventsHint() {
        int pending = eventQueue.size();
        return pending == 0 ? "" : "\n" + pending + " event(s) queued: poll_events reads them.";
    }

    /**
     * Runs a queued command, waiting for one at most the timeout: called by the debugger loop, which this returns
     * true to when the command resumed emulation.
     */
    public boolean serve(DebuggerLoop loop, long timeout, TimeUnit unit) throws InterruptedException {
        Command command = commands.poll(timeout, unit);
        if (command == null) {
            return false;
        }
        Command outer = running;
        running = command;
        boolean resumed;
        try {
            resumed = command.run(loop);
        } finally {
            running = outer;
        }
        if (!resumed) { // Back in the loop, which an emulation in the command left
            loopEntered();
        }
        return resumed;
    }

    /**
     * The debugger loop takes commands from now on.
     */
    public void loopEntered() {
        synchronized (stopLock) {
            accepting = true;
        }
    }

    /**
     * The debugger loop resumed emulation: the commands still queued are for a pause that has ended, and fail.
     */
    public void loopExited() {
        List<Command> stale = new ArrayList<>();
        synchronized (stopLock) {
            accepting = false;
            commands.drainTo(stale);
            for (Command command : stale) {
                command.done = true;
                command.result = McpTools.errorResult("Emulation resumed before " + command.tool + " ran.");
            }
            stopLock.notifyAll();
        }
    }

    /**
     * Publishes a stop: a pause in the debugger loop, or the end of a run. Stops are kept for poll_events whatever
     * the number of events queued, and end the wait of a tool that resumed emulation.
     */
    public void publishStop(JSONObject event, boolean pause) {
        eventQueue.add(event);
        synchronized (stopLock) {
            stopSeq++;
            lastStop = event;
            if (pause && running != null) {
                running.paused = true;
            }
            stopLock.notifyAll();
        }
        broadcastNotification(event);
    }

    /**
     * The debugger thread starts an emulation, out of a loop or in a command: commands wait until it pauses or the
     * command ends, so new ones are refused meanwhile.
     */
    public void executionStarted() {
        synchronized (stopLock) {
            accepting = false;
        }
    }

    /**
     * Publishes an event that is not a stop, to clients that listen and to poll_events.
     */
    public void publishEvent(JSONObject event) {
        queueEvent(event);
        broadcastNotification(event);
    }

    /**
     * Queues an event for poll_events, or counts it as dropped once {@link #MAX_QUEUED_EVENTS} are waiting.
     */
    void queueEvent(JSONObject event) {
        if (eventQueue.size() >= MAX_QUEUED_EVENTS) {
            droppedEvents.incrementAndGet();
        } else {
            eventQueue.add(event);
        }
    }

    int getPendingEventCount() {
        return eventQueue.size();
    }

    /**
     * Takes at most {@link #MAX_POLLED_EVENTS} events, waiting at most the timeout for the first.
     */
    List<JSONObject> pollEvents(long timeoutMs) throws InterruptedException {
        List<JSONObject> events = new ArrayList<>();
        JSONObject first = timeoutMs > 0 ? eventQueue.poll(timeoutMs, TimeUnit.MILLISECONDS) : eventQueue.poll();
        if (first != null) {
            events.add(first);
            eventQueue.drainTo(events, MAX_POLLED_EVENTS - 1);
        }
        return events;
    }

    /**
     * The events dropped since the last call.
     */
    long takeDroppedEvents() {
        return droppedEvents.getAndSet(0);
    }

    private void broadcastNotification(JSONObject data) {
        JSONObject notification = new JSONObject();
        notification.put("jsonrpc", "2.0");
        notification.put("method", "notifications/message");

        JSONObject params = new JSONObject();
        params.put("level", "info");
        params.put("logger", "unidbg");
        params.put("data", data.toJSONString());
        notification.put("params", params);

        sessions.entrySet().removeIf(entry -> entry.getValue().isClosed());
        for (McpSession session : sessions.values()) {
            session.sendNotification(notification);
        }
    }

    /**
     * Streamable HTTP: POST takes a message, GET opens a stream of the server's notifications.
     */
    private void handleMcp(HttpExchange exchange) throws IOException {
        if (rejectNonLocal(exchange)) {
            return;
        }
        String method = exchange.getRequestMethod();
        if ("POST".equals(method)) {
            handleStreamableHttp(exchange);
        } else if ("GET".equals(method)) {
            streamSession(exchange, false);
        } else {
            sendErrorResponse(exchange, 405, "Method Not Allowed");
        }
    }

    /**
     * The HTTP+SSE transport: GET opens a session, whose messages the client posts to /message. A POST is taken as
     * Streamable HTTP, for clients configured with this URL.
     */
    private void handleSse(HttpExchange exchange) throws IOException {
        String method = exchange.getRequestMethod();
        log.debug("[MCP] /sse {} from {} headers={}", method, exchange.getRemoteAddress(),
                exchange.getRequestHeaders().entrySet());
        if (rejectNonLocal(exchange)) {
            return;
        }
        if ("POST".equals(method)) {
            handleStreamableHttp(exchange);
        } else if ("GET".equals(method)) {
            streamSession(exchange, true);
        } else {
            sendErrorResponse(exchange, 405, "Method Not Allowed");
        }
    }

    /**
     * Holds an SSE stream open until the client goes: with the endpoint event for the HTTP+SSE transport, whose
     * responses it carries, or for the notifications alone.
     */
    private void streamSession(HttpExchange exchange, boolean withEndpoint) throws IOException {
        McpSession session = new McpSession();
        sessions.put(session.getSessionId(), session);
        log.debug("[MCP] SSE session created: {}", session.getSessionId());

        session.attachSseStream(exchange);
        if (withEndpoint) {
            session.sendEndpointEvent("/message");
        }

        int idleSeconds = 0;
        while (!session.isClosed()) {
            try {
                TimeUnit.SECONDS.sleep(1);
            } catch (InterruptedException e) {
                break;
            }
            if (++idleSeconds == SSE_KEEP_ALIVE_SECONDS) {
                idleSeconds = 0;
                session.sendKeepAlive();
            }
        }
        log.debug("[MCP] SSE session closed: {}", session.getSessionId());
        sessions.remove(session.getSessionId());
    }

    private void handleStreamableHttp(HttpExchange exchange) throws IOException {
        String body = IOUtils.toString(exchange.getRequestBody(), StandardCharsets.UTF_8);
        log.debug("[MCP] {} POST body: {}", exchange.getRequestURI().getPath(), body);
        JSONObject request;
        try {
            request = JSON.parseObject(body);
        } catch (Exception e) {
            log.warn("[MCP] Invalid JSON in POST {}: {}", exchange.getRequestURI().getPath(), e.getMessage());
            sendErrorResponse(exchange, 400, "Invalid JSON: " + e.getMessage());
            return;
        }
        if (request == null) {
            sendErrorResponse(exchange, 400, "Empty JSON body");
            return;
        }

        String rpcMethod = request.getString("method");
        Object id = request.get("id");

        if (rpcMethod != null && rpcMethod.startsWith("notifications/")) {
            log.debug("[MCP] notification: {}", rpcMethod);
            exchange.sendResponseHeaders(202, -1);
            exchange.close();
            return;
        }

        JSONObject response = buildJsonRpcResponse(id, rpcMethod, request.getJSONObject("params"));

        byte[] responseBytes = response.toJSONString().getBytes(StandardCharsets.UTF_8);
        log.debug("[MCP] POST response ({}): {} bytes", rpcMethod, responseBytes.length);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(200, responseBytes.length);
        exchange.getResponseBody().write(responseBytes);
        exchange.close();
    }

    private void handleMessage(HttpExchange exchange) throws IOException {
        if (rejectNonLocal(exchange)) {
            return;
        }

        if (!"POST".equals(exchange.getRequestMethod())) {
            sendErrorResponse(exchange, 405, "Method Not Allowed");
            return;
        }

        String query = exchange.getRequestURI().getQuery();
        String sessionId = null;
        if (query != null) {
            for (String param : query.split("&")) {
                if (param.startsWith("sessionId=")) {
                    sessionId = param.substring("sessionId=".length());
                    break;
                }
            }
        }

        McpSession session = sessionId != null ? sessions.get(sessionId) : null;
        if (session == null) {
            sendErrorResponse(exchange, 400, "Invalid session");
            return;
        }

        String body = IOUtils.toString(exchange.getRequestBody(), StandardCharsets.UTF_8);
        JSONObject request;
        try {
            request = JSON.parseObject(body);
        } catch (Exception e) {
            log.warn("[MCP] Invalid JSON in /message: {}", e.getMessage());
            sendErrorResponse(exchange, 400, "Invalid JSON: " + e.getMessage());
            return;
        }
        if (request == null) {
            sendErrorResponse(exchange, 400, "Empty JSON body");
            return;
        }

        exchange.sendResponseHeaders(202, -1);
        exchange.close();

        String method = request.getString("method");
        Object id = request.get("id");

        if (method != null && method.startsWith("notifications/")) {
            return;
        }

        JSONObject response = buildJsonRpcResponse(id, method, request.getJSONObject("params"));

        session.sendJsonRpcResponse(response);
    }

    private JSONObject buildJsonRpcResponse(Object id, String method, JSONObject params) {
        JSONObject response = new JSONObject();
        response.put("jsonrpc", "2.0");
        response.put("id", id);
        try {
            JSONObject result = dispatch(method, params);
            response.put("result", result);
        } catch (JsonRpcException e) {
            response.put("error", jsonRpcError(e.code, e.getMessage()));
        } catch (Exception e) {
            response.put("error", jsonRpcError(-32603, e.getMessage() != null ? e.getMessage() : e.toString()));
        }
        return response;
    }

    private static JSONObject jsonRpcError(int code, String message) {
        JSONObject error = new JSONObject();
        error.put("code", code);
        error.put("message", message);
        return error;
    }

    /**
     * A JSON-RPC error with its own code, where any other exception is an internal error (-32603).
     */
    static class JsonRpcException extends RuntimeException {
        private final int code;

        JsonRpcException(int code, String message) {
            super(message);
            this.code = code;
        }
    }

    private JSONObject dispatch(String method, JSONObject params) throws InterruptedException {
        if ("initialize".equals(method)) {
            return handleInitialize(params);
        }
        if ("tools/list".equals(method)) {
            return handleToolsList();
        }
        if ("tools/call".equals(method)) {
            return handleToolsCall(params);
        }
        if ("ping".equals(method)) {
            return new JSONObject();
        }
        throw new JsonRpcException(-32601, "Method not found: " + method);
    }

    private JSONObject handleInitialize(JSONObject params) {
        JSONObject result = new JSONObject();

        JSONObject serverInfo = new JSONObject();
        serverInfo.put("name", "unidbg-mcp");
        serverInfo.put("version", "1.0.0");
        result.put("serverInfo", serverInfo);

        JSONObject capabilities = new JSONObject();
        JSONObject tools = new JSONObject();
        tools.put("listChanged", false);
        capabilities.put("tools", tools);
        JSONObject logging = new JSONObject();
        capabilities.put("logging", logging);
        result.put("capabilities", capabilities);

        String requested = params.getString("protocolVersion");
        result.put("protocolVersion", PROTOCOL_VERSIONS.contains(requested) ? requested : PROTOCOL_VERSIONS.get(PROTOCOL_VERSIONS.size() - 1));
        result.put("instructions", buildInstructions());
        return result;
    }

    private String buildInstructions() {
        return "unidbg MCP — ARM emulator debugger for Android/iOS native libraries.\n\n" +
                "## State\n" +
                "- idle=true: paused, tools ready. idle=false: running, only check_connection and poll_events answer.\n" +
                "- running=true (paused inside emulation, at a breakpoint): call_function/call_symbol/dump_objc_class/dump_gpb_protobuf/allocate_memory(malloc) are unavailable.\n\n" +
                "## Modes\n" +
                "1. Breakpoint debug: paused at a breakpoint, all tools available. Resume → next breakpoint, or the program goes on and may exit.\n" +
                "2. Custom tools (DebugRunnable): repeatable runs. Set breakpoints/traces BEFORE calling a custom tool.\n\n" +
                "## Execution Flow\n" +
                "continue_execution, step_*, next_block and custom tools wait up to " + WAIT_SECONDS + "s and return the stop they lead to: " +
                "breakpoint_hit, or tool_completed when a tool that a breakpoint paused (a custom tool, call_function) finishes. " +
                "Past " + WAIT_SECONDS + "s they return 'still running': poll_events waits for the stop.\n" +
                "trace_read/trace_write/trace_code last until the next stop: set them again before resuming. " +
                "poll_events returns their events, at most " + MAX_POLLED_EVENTS + " per call.\n\n" +
                "## call_function/call_symbol Arg Format\n" +
                "Args array elements MUST be strings:\n" +
                "- Hex integer: \"0x1234\" or \"1234\" (BOTH parsed as hex. \"128\"=0x128=296 decimal)\n" +
                "- C string: \"s:hello world\" (auto-allocated)\n" +
                "- Byte array: \"b:48656c6c6f\" (hex-encoded, auto-allocated)\n" +
                "- Null: \"null\"\n\n" +
                "## ARM32 Thumb\n" +
                "An odd address is Thumb code: disassemble/assemble/patch and add_breakpoint use Thumb there. " +
                "An even address takes the current instruction set.\n\n" +
                "## Backend Capabilities\n" +
                "- Unicorn/Unicorn2: FULL (all tools)\n" +
                "- Hypervisor: PARTIAL (limited hw breakpoints, 1 code trace, no next_block/step_until_mnemonic)\n" +
                "- Dynarmic: PARTIAL (code trace and step, no memory trace/next_block)\n" +
                "- KVM: MINIMAL (breakpoints only, no trace/step)\n\n" +
                "## Tips\n" +
                "- Prefer add_breakpoint_by_symbol/add_breakpoint_by_offset over find_symbol + add_breakpoint.\n" +
                "- Use read_string/read_std_string/read_typed/read_pointer for structured data.\n" +
                "- find_symbol only has .dynsym/exports. For stripped symbols: address = module_base + IDA_offset.\n" +
                "- allocate_memory: malloc when stopped (efficient), mmap when running (page-aligned). free_memory to release.\n" +
                "- iOS: dump_objc_class/dump_gpb_protobuf call ObjC runtime internally, WILL modify registers/stack.";
    }

    private JSONObject handleToolsList() {
        JSONObject result = new JSONObject();
        JSONArray toolsArray = mcpTools.getToolSchemas();
        result.put("tools", toolsArray);
        return result;
    }

    private JSONObject handleToolsCall(JSONObject params) throws InterruptedException {
        String name = params.getString("name");
        JSONObject arguments = params.getJSONObject("arguments");
        if (arguments == null) {
            arguments = new JSONObject();
        }
        return mcpTools.callTool(name, arguments);
    }

    /**
     * The server has no authentication, so only serve local programs: refuse web pages (foreign Origin)
     * and DNS rebinding (foreign Host).
     */
    private boolean rejectNonLocal(HttpExchange exchange) throws IOException {
        String host = exchange.getRequestHeaders().getFirst("Host");
        String origin = exchange.getRequestHeaders().getFirst("Origin");
        if (isLoopback("http://" + host) && (origin == null || isLoopback(origin))) {
            return false;
        }
        sendErrorResponse(exchange, 403, "Forbidden: local clients only");
        return true;
    }

    private static boolean isLoopback(String url) {
        try {
            String host = URI.create(url).getHost();
            return "localhost".equalsIgnoreCase(host) || "127.0.0.1".equals(host);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private void sendErrorResponse(HttpExchange exchange, int code, String message) throws IOException {
        byte[] bytes = message.getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(code, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }

    /**
     * Whether the debugger is paused and takes commands.
     */
    public boolean isDebugIdle() {
        return accepting;
    }

    /**
     * Ends the traces the MCP tools set, which last until the next stop.
     */
    public void stopTraces() {
        mcpTools.stopTraces();
    }

    /**
     * An emulation ended with an exception, which a function call reports as -1.
     */
    public void emulateFailed(RuntimeException e) {
        mcpTools.emulateFailed(e);
    }
}
