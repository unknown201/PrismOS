/* Start-up of a C program that links no libc (user/c-hello): main with the words of the
 * command line and an empty environment, then the program's end with main's result.
 * `block` is what user/prism-crt builds: argc, argv, NULL, envp, NULL, the auxiliary vector. */
long __prism_call(long, long, long, long, long, long, long);
int main(int, char **, char **);

void __prism_start_c(long *block)
{
	int argc = (int)block[0];
	char **argv = (char **)(block + 1);
	int status = main(argc, argv, argv + argc + 1);
	__prism_call(231 /* exit_group */, status, 0, 0, 0, 0, 0);
	for (;;);
}
