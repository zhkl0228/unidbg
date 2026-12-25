#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>

// Resolves names, for DnsTest. A function returns 0, or the line of what was wrong.

#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)

int by_name() {
    struct hostent *host = gethostbyname("localhost");
    CHECK(host != NULL);
    CHECK(strcmp(host->h_name, "localhost") == 0 && host->h_aliases[0] == NULL);
    CHECK(host->h_addrtype == AF_INET && host->h_length == 4);
    CHECK(((struct in_addr *) host->h_addr_list[0])->s_addr == htonl(INADDR_LOOPBACK));

    CHECK(gethostbyname("unknown.invalid") == NULL); // h_errno stays as it is on Android 4.4
    return 0;
}

int by_address() {
    struct in_addr address = {htonl(INADDR_LOOPBACK)};
    struct hostent *host = gethostbyaddr(&address, sizeof(address), AF_INET);
    CHECK(host != NULL && strcmp(host->h_name, "localhost") == 0);
    CHECK(host->h_addrtype == AF_INET && host->h_length == 4);
    CHECK(memcmp(host->h_addr_list[0], &address, sizeof(address)) == 0 && host->h_addr_list[1] == NULL);
    return 0;
}

int by_address6() {
    struct in6_addr address = IN6ADDR_LOOPBACK_INIT;
    struct hostent *host = gethostbyaddr(&address, sizeof(address), AF_INET6);
    CHECK(host != NULL && strcmp(host->h_name, "ip6-localhost") == 0);
    CHECK(host->h_addrtype == AF_INET6 && host->h_length == 16);
    CHECK(memcmp(host->h_addr_list[0], &address, sizeof(address)) == 0 && host->h_addr_list[1] == NULL);
    return 0;
}

static int check_address(struct addrinfo *info, int port) {
    struct sockaddr_in *address = (struct sockaddr_in *) info->ai_addr;
    return info->ai_family == AF_INET && info->ai_addrlen == sizeof(struct sockaddr_in) && address->sin_family == AF_INET &&
        address->sin_addr.s_addr == htonl(INADDR_LOOPBACK) && address->sin_port == htons(port);
}

int address_info() {
    struct addrinfo hints;
    struct addrinfo *info;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    CHECK(getaddrinfo("localhost", "40000", &hints, &info) == 0);
    // Of one address, a socket of each kind that has ports.
    CHECK(check_address(info, 40000) && info->ai_socktype == SOCK_DGRAM && info->ai_protocol == IPPROTO_UDP);
    struct addrinfo *next = info->ai_next;
    CHECK(next != NULL && check_address(next, 40000) && next->ai_socktype == SOCK_STREAM && next->ai_protocol == IPPROTO_TCP);
    CHECK(next->ai_next == NULL);
    freeaddrinfo(info);

    hints.ai_socktype = SOCK_STREAM;
    CHECK(getaddrinfo("localhost", "https", &hints, &info) == 0);
    CHECK(check_address(info, 443) && info->ai_socktype == SOCK_STREAM && info->ai_protocol == IPPROTO_TCP);
    CHECK(info->ai_next == NULL);
    freeaddrinfo(info);

    hints.ai_protocol = IPPROTO_UDP; // which SOCK_STREAM is not
    CHECK(getaddrinfo("localhost", NULL, &hints, &info) != 0);
    CHECK(getaddrinfo("unknown.invalid", NULL, NULL, &info) != 0);
    return 0;
}
