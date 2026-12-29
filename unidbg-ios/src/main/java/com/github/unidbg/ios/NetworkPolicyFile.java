package com.github.unidbg.ios;

import com.github.unidbg.file.ios.DatalessFileIO;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.ios.file.SocketIO;
import com.github.unidbg.ios.kevent.KEventSource;
import com.github.unidbg.ios.mach.DynamicStore;
import com.github.unidbg.ios.mach.NameServerService;
import com.github.unidbg.ios.mach.NetworkAgent;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.apache.commons.codec.binary.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * What necp_open gives, for the "Network Extension Control Policies" since iOS 10: libnetwork describes a connection that it is
 * about to make, and is told of the path that it would take, as bsd/net/necp_client.c of xnu has it. The only policies are those
 * of configd, which add the agent with the servers for names, and there is no agent as that of a VPN, so the path is the route to
 * the address. In iOS 8 and 9 it asks for the policy itself, with some of the same parameters.
 */
final class NetworkPolicyFile extends DatalessFileIO implements KEventSource {

    private static final Logger log = LoggerFactory.getLogger(NetworkPolicyFile.class);

    static final int NECP_OPEN_FLAG_BACKGROUND = 0x2;

    private static final int ACTION_ADD = 1;
    private static final int ACTION_REMOVE = 2;
    private static final int ACTION_COPY_PARAMETERS = 3;
    private static final int ACTION_COPY_RESULT = 4;
    private static final int ACTION_COPY_AGENT = 8;
    private static final int ACTION_COPY_INTERFACE = 9;
    private static final int ACTION_COPY_ROUTE_STATISTICS = 11;
    private static final int ACTION_COPY_UPDATED_RESULT = 16;
    private static final int ACTION_ADD_FLOW = 17;
    private static final int ACTION_REMOVE_FLOW = 18;

    private static final int PARAMETER_APPLICATION = 1;
    private static final int PARAMETER_REAL_APPLICATION = 2;
    private static final int PARAMETER_DOMAIN = 3;
    private static final int PARAMETER_ACCOUNT = 4;
    private static final int PARAMETER_PID = 6;
    private static final int PARAMETER_UID = 7;
    private static final int PARAMETER_BOUND_INTERFACE = 9;
    private static final int PARAMETER_TRAFFIC_CLASS = 10;
    private static final int PARAMETER_IP_PROTOCOL = 11;
    private static final int PARAMETER_LOCAL_ADDRESS = 12;
    private static final int PARAMETER_REMOTE_ADDRESS = 13;
    private static final int PARAMETER_SCHEME_PORT = 37; // this and the next one only in macOS so far
    private static final int PARAMETER_POLICY_URL = 42;
    private static final int PARAMETER_PROHIBIT_INTERFACE = 100;
    private static final int PARAMETER_PROHIBIT_IF_TYPE = 101;
    private static final int PARAMETER_PROHIBIT_AGENT = 102;
    private static final int PARAMETER_PROHIBIT_AGENT_TYPE = 103;
    private static final int PARAMETER_REQUIRE_IF_TYPE = 111;
    private static final int PARAMETER_REQUIRE_AGENT = 112;
    private static final int PARAMETER_REQUIRE_AGENT_TYPE = 113;
    private static final int PARAMETER_PREFER_AGENT = 122;
    private static final int PARAMETER_PREFER_AGENT_TYPE = 123;
    private static final int PARAMETER_AVOID_AGENT = 124;
    private static final int PARAMETER_AVOID_AGENT_TYPE = 125;
    private static final int PARAMETER_TRIGGER_AGENT = 130;
    private static final int PARAMETER_ASSERT_AGENT = 131;
    private static final int PARAMETER_UNASSERT_AGENT = 132;
    private static final int PARAMETER_PARENT_ID = 150; // the client that this one was made for
    private static final int PARAMETER_OF_LIBNETWORK_1 = 151; // these three are for tools that list connections: the kernel does not know them
    private static final int PARAMETER_OF_LIBNETWORK_2 = 152;
    private static final int PARAMETER_URL = 153;
    private static final int PARAMETER_LOCAL_ENDPOINT = 200; // these two are for agents, with the same as the addresses
    private static final int PARAMETER_REMOTE_ENDPOINT = 201;
    private static final int PARAMETER_BROWSE_CATEGORY = 202;
    private static final int PARAMETER_DESCRIPTOR = 235; // since iOS 26, for the tools too: the descriptor for policies that the context of libnetwork shares
    private static final int PARAMETER_FLAGS = 250;

    private static final int PARAMETER_FLAG_LISTENER = 0x8;

    private static final int RESULT_CLIENT_ID = 1;
    private static final int RESULT_POLICY_RESULT = 2;
    private static final int RESULT_POLICY_RESULT_PARAMETER = 3;
    private static final int RESULT_INTERFACE_INDEX = 5;
    private static final int RESULT_AGENT = 6;
    private static final int RESULT_FLAGS = 7;
    private static final int RESULT_INTERFACE = 8;
    private static final int RESULT_EFFECTIVE_MTU = 10;

    private static final int RESULT_FLAG_IS_LOCAL = 0x1;
    private static final int RESULT_FLAG_IS_DIRECT = 0x2;
    private static final int RESULT_FLAG_HAS_IPV4 = 0x4;
    private static final int RESULT_FLAG_HAS_IPV6 = 0x8;
    private static final int RESULT_FLAG_SATISFIED = 0x20;

    private static final int POLICY_RESULT_NONE = 0;
    private static final int POLICY_RESULT_SOCKET_SCOPED = 12;

    private static final int GENERATION = 1; // of an interface or an agent, which none of them changes

    private static final int UUID_SIZE = 16;
    private static final int FLOW_ID = 0x1; // in the byte at 9
    private static final int INTERFACE_DETAILS_SIZE = 92; // struct necp_interface_details
    private static final int ROUTE_STATISTICS_SIZE = 72; // struct necp_stat_counts
    private static final int ADD_FLOW_SIZE = 36; // struct necp_client_add_flow

    private static final InetAddress[] ANY = {toAddress(new byte[4]), toAddress(new byte[16])};

    private static final class Client {
        final byte[] parameters;
        final byte[] result;
        boolean read;

        Client(byte[] parameters, byte[] result) {
            this.parameters = parameters;
            this.result = result;
        }
    }

    static final int MAX_MATCH_SIZE = 1024;
    private static final int MATCH_SIZE = 208; // struct necp_aggregate_result of iOS 9
    private static final int OLDER_MATCH_SIZE = 40; // of iOS 8, which ends before the interface
    private static final int MATCH_INTERFACE_OFFSET = 40;

    private final List<DarwinInterface> interfaces;
    private final DynamicStore store;
    private final Map<ByteBuffer, Client> clients = new LinkedHashMap<>(); // by their id
    private final Map<ByteBuffer, Client> flows = new LinkedHashMap<>(); // the client of each

    NetworkPolicyFile(List<DarwinInterface> interfaces, DynamicStore store) {
        super(IOConstants.O_RDONLY);
        this.interfaces = interfaces;
        this.store = store;
    }

    /**
     * What necp_match_policy gives: no policy, and in iOS 9 the interface that the route goes through.
     */
    byte[] match(byte[] data, int version) {
        ByteBuffer result = ByteBuffer.allocate(version == 8 ? OLDER_MATCH_SIZE : MATCH_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        Parameters parameters = readParameters(data, version == 8);
        DarwinInterface scope = findInterface(parameters.boundInterface);
        RouteMessages.Route route = findRoute(parameters.remote, scope);
        if (version != 8 && route != null) {
            result.putInt(MATCH_INTERFACE_OFFSET, (scope == null ? route.networkInterface : scope).index);
        }
        log.debug("The policy for {} on {} is none, route={}", parameters.remote, scope, route);
        return result.array();
    }

    /**
     * @param id     of a client, an agent or an interface
     * @param buffer that takes or gives what the action is about
     */
    int doAction(int action, Pointer id, int idSize, Pointer buffer, int size) {
        if (log.isDebugEnabled()) {
            log.debug("necp_client_action action={}, id={}, buffer={}, size={}", action, id, buffer, size);
        }
        switch (action) {
            case ACTION_ADD: {
                byte[] parameters = buffer.getByteArray(0, size);
                byte[] uuid = createId(false);
                clients.put(ByteBuffer.wrap(uuid), new Client(parameters, createResult(uuid, parameters)));
                id.write(0, uuid, 0, UUID_SIZE);
                return 0;
            }
            case ACTION_REMOVE: {
                Client client = clients.remove(ByteBuffer.wrap(id.getByteArray(0, UUID_SIZE)));
                flows.values().removeIf(owner -> owner == client);
                return client == null ? -UnixEmulator.ENOENT : 0;
            }
            case ACTION_COPY_PARAMETERS:
            case ACTION_COPY_RESULT:
            case ACTION_COPY_UPDATED_RESULT:
                return copy(action, id == null ? new byte[UUID_SIZE] : id.getByteArray(0, UUID_SIZE), buffer, size);
            case ACTION_COPY_ROUTE_STATISTICS: {
                if (!clients.containsKey(ByteBuffer.wrap(id.getByteArray(0, UUID_SIZE)))) {
                    return -UnixEmulator.ENOENT;
                }
                buffer.write(0, new byte[ROUTE_STATISTICS_SIZE], 0, ROUTE_STATISTICS_SIZE); // as for a route that nothing is counted for
                return 0;
            }
            case ACTION_ADD_FLOW: {
                Client client = clients.get(ByteBuffer.wrap(id.getByteArray(0, UUID_SIZE)));
                if (client == null) {
                    return -UnixEmulator.ENOENT;
                }
                byte[] request = buffer.getByteArray(0, size); // struct necp_client_add_flow
                if (!Arrays.equals(request, new byte[ADD_FLOW_SIZE])) {
                    throw new UnsupportedOperationException(Inspector.inspectString(request, "A flow with an agent, flags or statistics"));
                }
                byte[] uuid = createId(true);
                flows.put(ByteBuffer.wrap(uuid), client);
                buffer.write(UUID_SIZE, uuid, 0, UUID_SIZE);
                return 0;
            }
            case ACTION_REMOVE_FLOW:
                return flows.remove(ByteBuffer.wrap(id.getByteArray(0, UUID_SIZE))) == null ? -UnixEmulator.ENOENT : 0;
            case ACTION_COPY_AGENT:
                return copyAgent(id.getByteArray(0, UUID_SIZE), buffer, size);
            case ACTION_COPY_INTERFACE:
                return copyInterface(id.getInt(0), buffer, size);
            default:
                throw new UnsupportedOperationException(Inspector.inspectString(buffer == null ? new byte[0] : buffer.getByteArray(0, size), "necp_client_action action=" + action + ", id=" + id + ", idSize=" + idSize));
        }
    }

    /**
     * The kernel marks the ids of flows, so that those of clients are not taken for one.
     */
    private static byte[] createId(boolean flow) {
        UUID random = UUID.randomUUID();
        ByteBuffer id = ByteBuffer.allocate(UUID_SIZE).putLong(random.getMostSignificantBits()).putLong(random.getLeastSignificantBits());
        return id.put(9, (byte) (flow ? id.get(9) | FLOW_ID : id.get(9) & ~FLOW_ID)).array();
    }

    private int copy(int action, byte[] id, Pointer buffer, int size) {
        Client client;
        if (Arrays.equals(id, new byte[UUID_SIZE])) { // the first one that has something new
            client = action == ACTION_COPY_PARAMETERS ? null : clients.values().stream().filter(c -> !c.read).findFirst().orElse(null);
        } else {
            client = clients.get(ByteBuffer.wrap(id));
        }
        if (client == null) {
            return -UnixEmulator.ENOENT;
        }
        if (action == ACTION_COPY_UPDATED_RESULT && client.read) {
            return 0;
        }
        byte[] data = action == ACTION_COPY_PARAMETERS ? client.parameters : client.result;
        if (size < data.length) {
            return -UnixEmulator.EINVAL;
        }
        buffer.write(0, data, 0, data.length);
        client.read |= action != ACTION_COPY_PARAMETERS;
        return data.length;
    }

    private int copyAgent(byte[] uuid, Pointer buffer, int size) {
        for (NetworkAgent agent : NameServerService.createAgents(store)) {
            if (Arrays.equals(uuid, agent.getUuid())) {
                byte[] data = agent.getData();
                if (size < data.length) {
                    return -UnixEmulator.EINVAL;
                }
                buffer.write(0, data, 0, data.length);
                return 0;
            }
        }
        return -UnixEmulator.ENOENT;
    }

    private int copyInterface(int index, Pointer buffer, int size) {
        if (size < INTERFACE_DETAILS_SIZE) {
            return -UnixEmulator.EINVAL;
        }
        if (index == 0) {
            return -UnixEmulator.ENOENT;
        }
        byte[] details = new byte[INTERFACE_DETAILS_SIZE]; // which stays empty for one that is not there
        DarwinInterface networkInterface = findInterface(index);
        if (networkInterface != null) {
            byte[] name = networkInterface.name.getBytes(StandardCharsets.UTF_8);
            System.arraycopy(name, 0, details, 0, name.length);
            ByteBuffer.wrap(details).order(ByteOrder.LITTLE_ENDIAN).putInt(24, index).putInt(28, GENERATION).putInt(32, networkInterface.getFunctionalType()).putInt(44, networkInterface.mtu);
        }
        buffer.write(0, details, 0, details.length);
        return 0;
    }

    private DarwinInterface findInterface(int index) {
        return interfaces.stream().filter(networkInterface -> networkInterface.index == index).findFirst().orElse(null);
    }

    /**
     * @param name may be null
     */
    private DarwinInterface findInterface(String name) {
        return interfaces.stream().filter(networkInterface -> networkInterface.name.equals(name)).findFirst().orElse(null);
    }

    private static Parameters readParameters(byte[] data, boolean longSizes) {
        try {
            return new Parameters(data, longSizes);
        } catch (BufferUnderflowException | IndexOutOfBoundsException e) {
            throw new IllegalArgumentException(Inspector.inspectString(data, "The parameters for the path of a connection"), e);
        }
    }

    private static final class Parameters {
        InetAddress local, remote;
        String domain; // the name of the other side, null for none
        String boundInterface;
        int requiredType; // 0 for any
        final List<Integer> prohibitedTypes = new ArrayList<>();
        final List<String> prohibitedInterfaces = new ArrayList<>();
        boolean needsAgent;
        int flags;

        /**
         * Each has its type in a byte, the size in the next four, and then the value.
         *
         * @param longSizes when it takes eight for the size, as in iOS 8
         */
        Parameters(byte[] parameters, boolean longSizes) {
            ByteBuffer buffer = ByteBuffer.wrap(parameters).order(ByteOrder.LITTLE_ENDIAN);
            while (buffer.hasRemaining()) {
                int type = buffer.get() & 0xff;
                byte[] value = new byte[longSizes ? (int) buffer.getLong() : buffer.getInt()];
                buffer.get(value);
                add(type, value);
            }
        }

        private void add(int type, byte[] value) {
            switch (type) {
                case PARAMETER_APPLICATION: // these are for the policies
                case PARAMETER_REAL_APPLICATION:
                case PARAMETER_ACCOUNT:
                case PARAMETER_PID:
                case PARAMETER_UID:
                case PARAMETER_TRAFFIC_CLASS:
                case PARAMETER_IP_PROTOCOL:
                case PARAMETER_SCHEME_PORT:
                case PARAMETER_POLICY_URL:
                case PARAMETER_PROHIBIT_AGENT: // no interface has an agent that could be avoided
                case PARAMETER_PROHIBIT_AGENT_TYPE:
                case PARAMETER_PREFER_AGENT:
                case PARAMETER_PREFER_AGENT_TYPE:
                case PARAMETER_AVOID_AGENT:
                case PARAMETER_AVOID_AGENT_TYPE:
                case PARAMETER_LOCAL_ENDPOINT:
                case PARAMETER_REMOTE_ENDPOINT:
                case PARAMETER_PARENT_ID:
                case PARAMETER_OF_LIBNETWORK_1:
                case PARAMETER_OF_LIBNETWORK_2:
                case PARAMETER_URL:
                case PARAMETER_DESCRIPTOR:
                    break;
                case PARAMETER_DOMAIN:
                    domain = toText(value);
                    break;
                case PARAMETER_REQUIRE_AGENT:
                case PARAMETER_REQUIRE_AGENT_TYPE:
                    needsAgent = true;
                    break;
                case PARAMETER_BOUND_INTERFACE:
                    boundInterface = toText(value);
                    break;
                case PARAMETER_LOCAL_ADDRESS:
                    local = getAddress(value);
                    break;
                case PARAMETER_REMOTE_ADDRESS:
                    remote = getAddress(value);
                    break;
                case PARAMETER_PROHIBIT_INTERFACE:
                    prohibitedInterfaces.add(toText(value));
                    break;
                case PARAMETER_PROHIBIT_IF_TYPE:
                    prohibitedTypes.add((int) value[0]);
                    break;
                case PARAMETER_REQUIRE_IF_TYPE:
                    requiredType = value[0];
                    break;
                case PARAMETER_FLAGS:
                    flags = ByteBuffer.wrap(value).order(ByteOrder.LITTLE_ENDIAN).getInt();
                    break;
                case PARAMETER_TRIGGER_AGENT:
                case PARAMETER_ASSERT_AGENT:
                case PARAMETER_UNASSERT_AGENT:
                case PARAMETER_BROWSE_CATEGORY:
                    throw new UnsupportedOperationException(Inspector.inspectString(value, "Parameter " + type + " for the path of a connection"));
                default: // the kernel does not look at those that it does not know
                    log.warn("Unknown parameter {} for the path of a connection: {}", type, Hex.encodeHexString(value));
                    break;
            }
        }

        private static String toText(byte[] value) {
            return new String(value, 0, value.length - 1, StandardCharsets.UTF_8);
        }

        /**
         * @param value a struct necp_policy_condition_addr: a sockaddr behind the length of a prefix
         * @return null for one that says only the family, or nothing
         */
        private static InetAddress getAddress(byte[] value) {
            switch (value[2]) {
                case 0:
                    return null;
                case SocketIO.AF_INET:
                    return toAddress(Arrays.copyOfRange(value, 5, 9));
                case SocketIO.AF_INET6:
                    return toAddress(Arrays.copyOfRange(value, 9, 25));
                default:
                    throw new UnsupportedOperationException(Inspector.inspectString(value, "Unknown family of an address"));
            }
        }

        boolean isListener() {
            return (flags & PARAMETER_FLAG_LISTENER) != 0;
        }

        private boolean allows(DarwinInterface networkInterface) {
            int type = networkInterface.getFunctionalType();
            return (local == null || local.isAnyLocalAddress() || networkInterface.hasAddress(local)) &&
                    (requiredType == 0 || type == requiredType) && !prohibitedTypes.contains(type) && !prohibitedInterfaces.contains(networkInterface.name);
        }

        private boolean isScoped() {
            return requiredType != 0 || local != null && !local.isAnyLocalAddress();
        }
    }

    /**
     * An interface that the client can use, when it asks for something that not all of them have.
     */
    private DarwinInterface findMatch(Parameters parameters) {
        DarwinInterface primary = interfaces.stream().filter(networkInterface -> !networkInterface.isLoopback()).findFirst().orElse(null);
        if (primary != null && parameters.allows(primary)) {
            return primary;
        }
        return parameters.isScoped() ? interfaces.stream().filter(parameters::allows).findFirst().orElse(null) : null;
    }

    /**
     * Without an interface that serves, the path is not satisfied.
     */
    private byte[] createResult(byte[] id, byte[] data) {
        Parameters parameters = readParameters(data, false);
        DarwinInterface scope = null, path = null;
        int flags = 0;
        boolean possible = !parameters.needsAgent;
        if (parameters.boundInterface != null) {
            scope = findInterface(parameters.boundInterface);
        } else if (parameters.isScoped() || !parameters.prohibitedTypes.isEmpty() || !parameters.prohibitedInterfaces.isEmpty()) {
            DarwinInterface match = findMatch(parameters);
            possible &= match != null;
            scope = parameters.isScoped() ? match : null;
        }
        if (possible) {
            RouteMessages.Route route = findRoute(parameters.remote, scope);
            if (route != null) {
                path = route.networkInterface;
                if (!parameters.isListener()) {
                    flags = route.isLocal() ? RESULT_FLAG_IS_LOCAL | RESULT_FLAG_IS_DIRECT : route.isDirect() ? RESULT_FLAG_IS_DIRECT : 0;
                }
                flags |= hasRoute(ANY[0], path) ? RESULT_FLAG_HAS_IPV4 : 0;
                flags |= hasRoute(ANY[1], path) ? RESULT_FLAG_HAS_IPV6 : 0;
            }
        }
        if (path != null || parameters.isListener()) {
            flags |= RESULT_FLAG_SATISFIED;
        }

        ByteBuffer result = ByteBuffer.allocate(256).order(ByteOrder.LITTLE_ENDIAN);
        put(result, RESULT_FLAGS, flags);
        put(result, RESULT_CLIENT_ID, id);
        boolean scoped = path != null && path == scope;
        put(result, RESULT_POLICY_RESULT, scoped ? POLICY_RESULT_SOCKET_SCOPED : POLICY_RESULT_NONE);
        if (scoped) {
            put(result, RESULT_POLICY_RESULT_PARAMETER, path.index);
        }
        if (path != null) {
            put(result, RESULT_INTERFACE_INDEX, path.index);
            put(result, RESULT_EFFECTIVE_MTU, path.mtu);
        }
        if (possible) {
            NameServerService.createAgents(store).stream().filter(agent -> agent.isFor(parameters.domain)).findFirst().
                    ifPresent(agent -> put(result, RESULT_AGENT, ByteBuffer.allocate(4 + UUID_SIZE).order(ByteOrder.LITTLE_ENDIAN).putInt(GENERATION).put(agent.getUuid()).array()));
        }
        if (path != null) {
            put(result, RESULT_INTERFACE, ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putInt(GENERATION).putInt(path.index).array());
        }
        log.debug("The path to {} is {}, flags=0x{}, scope={}", parameters.remote, path, Integer.toHexString(flags), scope);
        return Arrays.copyOf(result.array(), result.position());
    }

    private static void put(ByteBuffer result, int type, int value) {
        result.put((byte) type).putInt(4).putInt(value);
    }

    private static void put(ByteBuffer result, int type, byte[] value) {
        result.put((byte) type).putInt(value.length).put(value);
    }

    private boolean hasRoute(InetAddress destination, DarwinInterface networkInterface) {
        return RouteMessages.findRoute(destination, interfaces, networkInterface.index) != null;
    }

    /**
     * @param destination null for any
     * @param scope       the interface that it has to go through, null for any
     */
    private RouteMessages.Route findRoute(InetAddress destination, DarwinInterface scope) {
        for (InetAddress address : destination == null ? ANY : new InetAddress[]{destination}) {
            RouteMessages.Route route = RouteMessages.findRoute(address, interfaces, scope == null ? RouteMessages.ANY_SCOPE : scope.index);
            if (route != null) {
                return route;
            }
        }
        return null;
    }

    private static InetAddress toAddress(byte[] ip) {
        try {
            return InetAddress.getByAddress(ip);
        } catch (UnknownHostException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public boolean canRead() {
        return clients.values().stream().anyMatch(client -> !client.read);
    }

    @Override
    public boolean hasInput(long lowWaterMark) {
        return true;
    }

    @Override
    public boolean hasSpace(long lowWaterMark) {
        return false;
    }

    @Override
    public long getInputSize() {
        return 0;
    }

    @Override
    public long getOutputSpace() {
        return 0;
    }

    @Override
    public int getPendingError() {
        return 0;
    }

    @Override
    public long getTotalInput() {
        return clients.size();
    }

    @Override
    public long getTotalSpace() {
        return 0;
    }

    @Override
    public void close() {
    }

    @Override
    public String toString() {
        return "necp@" + Integer.toHexString(hashCode());
    }

}
