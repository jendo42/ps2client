#ifndef __DISCOVER_H__
#define __DISCOVER_H__

 // Find ps2link on the local network with mDNS. Each one announces itself as
 // <mac>._ps2link._udp.local, where <mac> is 12 hex digits.

 #define DISCOVER_MAX 64

 // Default time to wait for answers.
 #define DISCOVER_TIMEOUT_MS 2000

 typedef struct {
  char mac[13];
  char ip[16];
  char version[33];
 } discover_ps2_t;

 // Fill in list with the ones that answer. Stops at the first one if first is
 // set, at the one with this mac if mac is not NULL (and returns only that one),
 // else after timeout_ms. Returns their number, -1 if the query cannot be sent.
 int discover_find(discover_ps2_t *list, int max, const char *mac, int first, int timeout_ms);

 // Is this a mac address: 12 hex digits, or 6 pairs with ':' or '-' between
 // them, optionally followed by ".local"? Writes it as 12 lowercase digits.
 int discover_parse_mac(const char *string, char mac[13]);

 // Parse an answer to the query with this id. sender is used if it does not
 // tell the address. Returns 0 if it describes a ps2link, else -1.
 int discover_parse_answer(const unsigned char *packet, int size, unsigned int id, const char *sender, discover_ps2_t *ps2);

#endif
