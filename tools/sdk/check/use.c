/* Built by the compiler wrapper alone, with what x86_64-prismos-pkg-config says about the
 * library the CMake part installed into the sysroot; `run sdk-pkg-check`. */
#include <stdio.h>
#include <part.h>

int main(void)
{
#ifdef SDKPART
	printf("sdk-pkg-check: %s (%.3f)\n", sdk_part(9.0) == 3.0 ? "OK" : "FAILED", sdk_part(9.0));
	return 0;
#else
	puts("sdk-pkg-check: FAILED (no SDKPART from pkg-config)");
	return 1;
#endif
}
