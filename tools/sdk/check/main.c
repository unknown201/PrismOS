/* Built by CMake with the SDK's toolchain file; `run sdk-cmake-check a b`. */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "part.h"

static void *thread(void *arg) { *(int *)arg = 42; return 0; }

int main(int argc, char **argv)
{
	int value = 0, ok;
	pthread_t t;
	pthread_create(&t, 0, thread, &value);
	pthread_join(t, 0);
	char *text = malloc(100);
	snprintf(text, 100, "%s argc=%d sqrt2=%.6f thread=%d", argv[0], argc, sdk_part(2.0), value);
	ok = !strcmp(text, "sdk-cmake-check argc=3 sqrt2=1.414214 thread=42");
#if !defined(__unix__) || !defined(__prismos__) || defined(__linux__)
	ok = 0;
#endif
	printf("sdk-cmake-check: %s (%s)\n", ok ? "OK" : "FAILED", text);
	return !ok;
}
