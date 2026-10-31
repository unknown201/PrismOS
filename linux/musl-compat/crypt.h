/* musl implements crypt() and crypt_r() but Debian's musl-dev ships no crypt.h; nginx
 * includes it unconditionally on Linux. Layout matches musl's struct crypt_data. */
#ifndef _CRYPT_H
#define _CRYPT_H
struct crypt_data {
    int initialized;
    char __buf[256];
};
char *crypt(const char *, const char *);
char *crypt_r(const char *, const char *, struct crypt_data *);
#endif
