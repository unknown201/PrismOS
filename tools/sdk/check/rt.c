/* The compiler's helper functions from compiler-rt's builtins (128-bit division,
 * conversions between 128-bit integers and floating point, `long double`, complex
 * division): `run sdk-rt-check`. Built by the compiler wrapper; without
 * libclang_rt.builtins.a in the sysroot this does not link. */
#include <complex.h>
#include <stdio.h>

int main(void)
{
	volatile unsigned __int128 big = ((unsigned __int128)1 << 100) + 12345, by = 1000003;
	unsigned __int128 q = big / by, r = big % by;
	int division = (unsigned long long)(q >> 64) == QHI && (unsigned long long)q == QLO && (unsigned long long)r == REM;
	volatile double as_double = (double)big;
	volatile long double as_long = (long double)((unsigned __int128)1 << 100);
	int conversions = as_double == 0x1p100 && (unsigned __int128)as_long == (unsigned __int128)1 << 100 && (__int128)(volatile double){ -3e20 } == -(__int128)300000000000000000000.0;
	volatile long double third = 1.0L / 3;
	int extended = (long)(third * 3000000 + 0.5L) == 1000000 && sizeof(long double) == 16;
	volatile double complex a = 1.0 + 2.0 * I, b = 3.0 - 1.0 * I;
	double complex quotient = a / b, product = a * b;
	int complexes = creal(quotient) == 0.1 && cimag(quotient) == 0.7 && creal(product) == 5.0 && cimag(product) == 5.0;
	char text[64];
	snprintf(text, sizeof text, "%.6Lf %.3f", third, as_double / 0x1p100);
	int ok = division && conversions && extended && complexes;
	printf("sdk-rt-check: %s (%d %d %d %d, %s)\n", ok ? "OK" : "FAILED", division, conversions, extended, complexes, text);
	return !ok;
}
