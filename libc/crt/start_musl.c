/* Start-up of a C program on musl: musl's own __libc_start_main, given what a Linux
 * kernel would have left on the stack (`block`, built by user/prism-crt: argc, argv, NULL,
 * envp, NULL, the auxiliary vector with the program headers for thread-local storage).
 * It sets up the thread pointer, runs the constructors, calls main and exits with its
 * result. The loader has applied the relocations already, so this is crt1, not rcrt1. */
int main();
int __libc_start_main(int (*)(), int, char **, void (*)(), void (*)(), void (*)());

void __prism_start_c(long *block)
{
	__libc_start_main(main, (int)block[0], (char **)(block + 1), 0, 0, 0);
}
