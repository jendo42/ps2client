
 #include <stdio.h>
 #include <string.h>
#ifndef _WIN32
 #include <arpa/inet.h>
 #include <ifaddrs.h>
 #include <net/if.h>
 #include <netinet/in.h>
 #include <unistd.h>
#endif

 #include "discover.h"
 #include "network.h"
 #include "utility.h"

 #define MDNS_PORT  5353
 #define MDNS_GROUP 0xe00000fbu // 224.0.0.251
 #define SERVICE    "_ps2link._udp.local"

 #define TYPE_A   1
 #define TYPE_TXT 16
 #define TYPE_SRV 33

 #define MAX_INTERFACES 16
 #define QUERY_INTERVAL_MS 500

 ///////////////////
 // DNS FUNCTIONS //
 ///////////////////

 static unsigned int get16(const unsigned char *data) { return (data[0] << 8) | data[1]; }

 // Read the name at position into a string. Returns the position after it, -1 on error.
 static int read_name(const unsigned char *packet, int size, int position, char *name, int name_size) {
  int end = -1, jumps = 0, used = 0;

  for (;;) { int length;

   if (position >= size) { return -1; }
   length = packet[position];

   // The rest of the name is elsewhere in the packet.
   if ((length & 0xc0) == 0xc0) {
    if (position + 1 >= size || ++jumps > 16) { return -1; }
    if (end < 0) { end = position + 2; }
    position = ((length & 0x3f) << 8) | packet[position + 1];
    continue;
   }

   if (length > 63 || position + 1 + length > size || used + length + 2 > name_size) { return -1; }
   if (length == 0) { name[used] = 0; return end < 0 ? position + 1 : end; }
   if (used > 0) { name[used++] = '.'; }
   memcpy(&name[used], &packet[position + 1], length); used += length;
   position += 1 + length;

  }

 }

 static int lower(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }

 static int same_name(const char *a, const char *b) {
  while (*a && lower(*a) == lower(*b)) { a++; b++; }
  return *a == 0 && *b == 0;
 }

 // Is the name <mac>.suffix? Writes the mac as lowercase digits.
 static int name_mac(const char *name, const char *suffix, char mac[13]) { int loop0;

  for (loop0=0; loop0<12; loop0++) {
   mac[loop0] = lower(name[loop0]);
   if (mac[loop0] == 0 || strchr("0123456789abcdef", mac[loop0]) == NULL) { return -1; }
  }
  mac[12] = 0;
  return (name[12] == '.' && same_name(&name[13], suffix)) ? 0 : -1;

 }

 int discover_parse_mac(const char *string, char mac[13]) { int loop0; char separator = 0;

  for (loop0=0; loop0<12; loop0++) {
   if (loop0 == 2 && (*string == ':' || *string == '-')) { separator = *string; }
   if (separator && loop0 > 0 && (loop0 & 1) == 0 && *string++ != separator) { return -1; }
   mac[loop0] = lower(*string);
   if (mac[loop0] == 0 || strchr("0123456789abcdef", mac[loop0]) == NULL) { return -1; }
   string++;
  }
  mac[12] = 0;
  return (*string == 0 || same_name(string, ".local")) ? 0 : -1;

 }

 int discover_parse_answer(const unsigned char *packet, int size, unsigned int id, const char *sender, discover_ps2_t *ps2) {
  int loop0, loop1, pass, position, records, found = 0; char name[256], mac[13];

  if (size < 12 || get16(packet) != id || !(packet[2] & 0x80) || (packet[3] & 0x0f) != 0) { return -1; }
  records = get16(&packet[6]) + get16(&packet[8]) + get16(&packet[10]);

  memset(ps2, 0, sizeof(*ps2));
  snprintf(ps2->ip, sizeof(ps2->ip), "%s", sender);
  snprintf(ps2->version, sizeof(ps2->version), "?");

  // First find the service, then what belongs to it, in whatever order they are.
  for (pass=0; pass<2; pass++) {

   // Skip the questions.
   position = 12;
   for (loop0=0; loop0<(int)get16(&packet[4]); loop0++) {
    position = read_name(packet, size, position, name, sizeof(name));
    if (position < 0 || position + 4 > size) { return -1; }
    position += 4;
   }

   for (loop0=0; loop0<records; loop0++) { int type, length; const unsigned char *data;

    position = read_name(packet, size, position, name, sizeof(name));
    if (position < 0 || position + 10 > size) { return -1; }
    type = get16(&packet[position]); length = get16(&packet[position + 8]);
    data = &packet[position + 10];
    position += 10 + length;
    if (position > size) { return -1; }

    if (pass == 0) {
     if (type == TYPE_SRV && !found && name_mac(name, SERVICE, mac) == 0) { memcpy(ps2->mac, mac, sizeof(mac)); found = 1; }
    } else if (type == TYPE_A && length == 4 && name_mac(name, "local", mac) == 0 && strcmp(mac, ps2->mac) == 0) {
     snprintf(ps2->ip, sizeof(ps2->ip), "%d.%d.%d.%d", data[0], data[1], data[2], data[3]);
    } else if (type == TYPE_TXT && name_mac(name, SERVICE, mac) == 0 && strcmp(mac, ps2->mac) == 0) {

     // A list of strings, each after a byte with its length.
     for (loop1=0; loop1<length && loop1 + 1 + data[loop1] <= length; loop1 += 1 + data[loop1]) {
      if (data[loop1] > 8 && memcmp(&data[loop1 + 1], "version=", 8) == 0) { int used = 0;

       // This goes to the terminal, so print only what is harmless there.
       for (; used < data[loop1] - 8 && used < (int)sizeof(ps2->version) - 1; used++) { int c = data[loop1 + 9 + used];
        ps2->version[used] = (c > 0x20 && c < 0x7f) ? c : '?';
       }
       ps2->version[used] = 0;

      }
     }

    }

   }

   if (!found) { return -1; }

  }

  // End function.
  return 0;

 }

 ////////////////////////
 // DISCOVER FUNCTIONS //
 ////////////////////////

 // The addresses of the network interfaces. The query goes out on each of them:
 // the default one may well be a vpn or a virtual machine network.
 static int find_interfaces(struct in_addr *list, int max) { int count = 0;
#ifdef _WIN32
  char name[256]; struct hostent *host;

  if (gethostname(name, sizeof(name)) == 0 && (host = gethostbyname(name)) != NULL && host->h_addrtype == AF_INET) {
   while (count < max && host->h_addr_list[count] != NULL) { memcpy(&list[count], host->h_addr_list[count], sizeof(list[0])); count++; }
  }
#else
  struct ifaddrs *interfaces, *entry;

  if (getifaddrs(&interfaces) < 0) { return 0; }
  for (entry=interfaces; entry && count<max; entry=entry->ifa_next) {
   if (entry->ifa_addr == NULL || entry->ifa_addr->sa_family != AF_INET) { continue; }
   if (!(entry->ifa_flags & IFF_UP) || !(entry->ifa_flags & IFF_MULTICAST) || (entry->ifa_flags & IFF_LOOPBACK)) { continue; }
   list[count++] = ((struct sockaddr_in *)entry->ifa_addr)->sin_addr;
  }
  freeifaddrs(interfaces);
#endif
  return count;
 }

 // Open a socket that sends multicast packets from this interface. It gets its
 // own port, not 5353, so it does not compete with other mDNS software here, and
 // the answers come back to this socket alone.
 static int open_socket(struct in_addr address) { int sock; unsigned char ttl = 255;
  struct sockaddr_in sockaddr;

  memset(&sockaddr, 0, sizeof(sockaddr));
  sockaddr.sin_family = AF_INET;
  sockaddr.sin_addr = address;

  sock = socket(AF_INET, SOCK_DGRAM, 0); if (sock < 0) { return -1; }
  if (bind(sock, (struct sockaddr *)&sockaddr, sizeof(sockaddr)) < 0 ||
      setsockopt(sock, IPPROTO_IP, IP_MULTICAST_IF, (const char *)&address, sizeof(address)) < 0) { network_disconnect(sock); return -1; }
  setsockopt(sock, IPPROTO_IP, IP_MULTICAST_TTL, (const char *)&ttl, sizeof(ttl));
  return sock;

 }

 int discover_find(discover_ps2_t *list, int max, const char *mac, int first, int timeout_ms) {
  static const unsigned char question[] = "\x08_ps2link\x04_udp\x05local\0\0\x0c\0\x01"; // PTR, IN
  struct in_addr interfaces[MAX_INTERFACES]; struct sockaddr_in group;
  int sockets[MAX_INTERFACES], count, opened = 0, sent = 0, found = 0, loop0, loop1;
  unsigned char query[12 + sizeof(question) - 1] = { 0 }; unsigned int id;
  long long start = time_ms(), next = start, now;

  count = find_interfaces(interfaces, MAX_INTERFACES);
  if (count == 0) { interfaces[0].s_addr = htonl(INADDR_ANY); count = 1; }
  for (loop0=0; loop0<count; loop0++) { if ((sockets[opened] = open_socket(interfaces[loop0])) >= 0) { opened++; } }

  // Build the query: an id that the answers repeat, and one question.
  id = (unsigned int)(start ^ (start >> 16)) & 0xffff;
  query[0] = id >> 8; query[1] = id & 0xff; query[5] = 1;
  memcpy(&query[12], question, sizeof(question) - 1);

  memset(&group, 0, sizeof(group));
  group.sin_family = AF_INET;
  group.sin_port = htons(MDNS_PORT);
  group.sin_addr.s_addr = htonl(MDNS_GROUP);

  while (opened > 0 && (now = time_ms()) < start + timeout_ms) { fd_set fds; struct timeval tv; int wait, highest = 0;

   // Packets get lost, so ask more than once.
   if (now >= next && now < start + 3 * QUERY_INTERVAL_MS) {
    for (loop0=0; loop0<opened; loop0++) {
     if (sendto(sockets[loop0], (const char *)query, sizeof(query), 0, (struct sockaddr *)&group, sizeof(group)) == (int)sizeof(query)) { sent = 1; }
    }
    next = now + QUERY_INTERVAL_MS;
   }

   // Wait for an answer, or until it is time for the next query.
   wait = start + timeout_ms - now;
   if (now < start + 3 * QUERY_INTERVAL_MS && next - now < wait) { wait = next > now ? next - now : 0; }
   tv.tv_sec = wait / 1000; tv.tv_usec = (wait % 1000) * 1000;
   FD_ZERO(&fds);
   for (loop0=0; loop0<opened; loop0++) { FD_SET(sockets[loop0], &fds); if (sockets[loop0] > highest) { highest = sockets[loop0]; } }
   if (select(highest + 1, &fds, NULL, NULL, &tv) <= 0) { continue; }

   for (loop0=0; loop0<opened; loop0++) { unsigned char packet[1500]; struct sockaddr_in from; socklen_t length = sizeof(from); int size; discover_ps2_t ps2;

    if (!FD_ISSET(sockets[loop0], &fds)) { continue; }
    size = recvfrom(sockets[loop0], (char *)packet, sizeof(packet), 0, (struct sockaddr *)&from, &length);
    if (size <= 0 || from.sin_port != htons(MDNS_PORT)) { continue; }
    if (discover_parse_answer(packet, size, id, inet_ntoa(from.sin_addr), &ps2) < 0) { continue; }
    if (mac != NULL && strcmp(mac, ps2.mac) != 0) { continue; }

    // It answers each query, on each interface.
    for (loop1=0; loop1<found; loop1++) { if (strcmp(list[loop1].mac, ps2.mac) == 0) { break; } }
    if (loop1 < found || found >= max) { continue; }
    list[found++] = ps2;
    if (first || mac != NULL) { goto done; }

   }

  }

 done:
  for (loop0=0; loop0<opened; loop0++) { network_disconnect(sockets[loop0]); }
  return (found > 0 || sent) ? found : -1;

 }
