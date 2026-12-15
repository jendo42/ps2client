#include <stdio.h>
#include <string.h>
#include "../src/discover.h"

static int failures;
static void check(int ok, const char *name) { printf("%s %s\n", ok ? "PASS" : "FAIL", name); failures += !ok; }
static int mac_is(const char *string, const char *want)
{
    char mac[13];
    return discover_parse_mac(string, mac) == 0 && strcmp(mac, want) == 0;
}

/* SRV, TXT and A of one ps2link; names compressed, TXT and A before the SRV */
static const unsigned char answer[] =
    "\x12\x34\x84\0\0\0\0\0\0\0\0\x03"
    "\x0c" "00041F123456\x08_ps2link\x04_udp\x05local\0" "\0\x10\x80\x01\0\0\0\x78\0\x0f" "\x0eversion=v1\x1b[2J"
    "\x0c" "00041f123456\xc0\x27" "\0\x01\x80\x01\0\0\0\x78\0\x04\x0a\x01\x02\x03"
    "\xc0\x0c" "\0\x21\x80\x01\0\0\0\x78\0\x08\0\0\0\0\x47\x12\xc0\x48";

int main(void)
{
    char mac[13];
    unsigned char packet[sizeof(answer)];
    discover_ps2_t ps2;
    int size = sizeof(answer) - 1, i, value, ok = 1;

    check(mac_is("00041F12345a", "00041f12345a") && mac_is("00:04:1f:12:34:5A", "00041f12345a") &&
          mac_is("00-04-1f-12-34-5a", "00041f12345a") && mac_is("00041f12345a.local", "00041f12345a"), "mac address forms");
    check(discover_parse_mac("192.168.1.34", mac) && discover_parse_mac("", mac) && discover_parse_mac("00041f1234", mac) &&
          discover_parse_mac("00041f12345a7", mac) && discover_parse_mac("00:04:1f:12:34", mac) &&
          discover_parse_mac("00:04-1f:12:34:5a", mac) && discover_parse_mac("playstation2", mac), "other hostnames are not mac addresses");

    check(discover_parse_answer(answer, size, 0x1234, "9.9.9.9", &ps2) == 0 && !strcmp(ps2.mac, "00041f123456") &&
          !strcmp(ps2.ip, "10.1.2.3"), "answer in any record order");
    check(!strcmp(ps2.version, "v1?[2J"), "version is safe to print");
    check(discover_parse_answer(answer, size, 0x1235, "9.9.9.9", &ps2) < 0, "answer to another query");

    /* Corrupt packets: no crash, and the strings stay terminated. */
    for (i = 0; i < size; i++) { if (discover_parse_answer(answer, i, 0x1234, "9.9.9.9", &ps2) == 0) { ok = 0; } }
    for (i = 0; i < size; i++) {
        for (value = 0; value < 256; value++) {
            memcpy(packet, answer, size);
            packet[i] = value;
            discover_parse_answer(packet, size, 0x1234, "9.9.9.9", &ps2);
            if (ps2.mac[12] || ps2.ip[15] || ps2.version[32]) { ok = 0; }
        }
    }
    check(ok, "truncated and corrupt answers");
    return failures != 0;
}
