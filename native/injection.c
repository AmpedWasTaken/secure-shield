#include <stddef.h>
#include "libinjection.h"

/* Stable ABI shared by the Node addon and PHP integration. */
int shield_sqli(const char *input, size_t length) {
    char fingerprint[8] = {0};
    if (!input || length > 65536) return -1;
    return (int)libinjection_sqli(input, length, fingerprint);
}

int shield_xss(const char *input, size_t length) {
    if (!input || length > 65536) return -1;
    return (int)libinjection_xss(input, length);
}
