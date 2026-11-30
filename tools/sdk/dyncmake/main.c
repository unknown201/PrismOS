#include <stdio.h>
int dyncm_twice(int x);
int main(void)
{
	if (dyncm_twice(21) != 42) {
		printf("sdk-dyn-cmake-check: FAILED\n");
		return 1;
	}
	printf("sdk-dyn-cmake-check: a shared library built by CMake: OK\n");
	return 0;
}
