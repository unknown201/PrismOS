/* libdynpart.so: the shared library of the dynamic-linking check (tools/build_dyn_check.py). */
#ifndef DYNPART_H
#define DYNPART_H
extern int dynpart_counter;
int dynpart_add(int a, int b);
int dynpart_started(void);
int dynpart_count(void);
/* A counter each thread has for itself: bumps it and returns it. */
int dynpart_tls_bump(void);
const char *dynpart_text(void);
#endif
