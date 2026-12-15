/* Answers mDNS queries for _ps2link._udp.local like one or more ps2links would.
 *
 *   fake_mdns <local ip> <mac> <ip> <version> [<mac> <ip> <version>]... */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

static unsigned char packet[1500];
static int used;

static void put(const void *data, int size) { memcpy(&packet[used], data, size); used += size; }
static void put16(int value) { unsigned char data[2] = {value >> 8, value & 0xff}; put(data, 2); }
static void put_name(const char *name)
{
    while (*name) {
        unsigned char length = strcspn(name, ".");
        put(&length, 1);
        put(name, length);
        name += length + (name[length] == '.');
    }
    put("", 1);
}
static int record(const char *mac, const char *suffix, int type)
{
    char name[128];
    snprintf(name, sizeof(name), "%s%s", mac, suffix);
    put_name(name);
    put16(type); put16(1); put16(0); put16(10); put16(0);
    return used;
}
static void end(int start) { int size = used - start; packet[start - 2] = size >> 8; packet[start - 1] = size; }

int main(int argc, char **argv)
{
    struct sockaddr_in addr = {0}, from;
    struct ip_mreq group;
    int sock = socket(AF_INET, SOCK_DGRAM, 0);

    if (argc < 5) return 64;
    group.imr_interface.s_addr = inet_addr(argv[1]);
    group.imr_multiaddr.s_addr = inet_addr("224.0.0.251");
    addr.sin_family = AF_INET;
    addr.sin_port = htons(5353);
    if (sock < 0 || bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        setsockopt(sock, IPPROTO_IP, IP_ADD_MEMBERSHIP, &group, sizeof(group)) < 0) { perror("fake_mdns"); return 1; }

    for (;;) {
        static const unsigned char question[] = "\x08_ps2link\x04_udp\x05local\0\0\x0c\0\x01";
        unsigned char query[1500];
        socklen_t length = sizeof(from);
        int size = recvfrom(sock, query, sizeof(query), 0, (struct sockaddr *)&from, &length), i, start;

        if (size != 12 + (int)sizeof(question) - 1 || query[5] != 1 || memcmp(&query[12], question, sizeof(question) - 1)) continue;
        for (i = 2; i + 2 < argc; i += 3) {
            char text[128], host[64];
            struct in_addr ip;
            unsigned char textlen;

            used = 0;
            put(query, 2); put16(0x8400); put16(1); put16(1); put16(0); put16(3);
            put(question, sizeof(question) - 1);
            start = record("", "_ps2link._udp.local", 12);
            snprintf(text, sizeof(text), "%s._ps2link._udp.local", argv[i]); put_name(text); end(start);
            start = record(argv[i], "._ps2link._udp.local", 33);
            put16(0); put16(0); put16(0x4712);
            snprintf(host, sizeof(host), "%s.local", argv[i]); put_name(host); end(start);
            start = record(argv[i], "._ps2link._udp.local", 16);
            textlen = snprintf(text, sizeof(text), "version=%s", argv[i + 2]);
            put(&textlen, 1); put(text, textlen); end(start);
            start = record(argv[i], ".local", 1);
            ip.s_addr = inet_addr(argv[i + 1]); put(&ip, 4); end(start);
            sendto(sock, packet, used, 0, (struct sockaddr *)&from, length);
        }
    }
}
