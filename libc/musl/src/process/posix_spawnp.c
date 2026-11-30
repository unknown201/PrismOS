/* PrismOS: programs are installed by name; there is no search path to walk, so
 * posix_spawnp is posix_spawn (libc/musl/src/process/posix_spawn.c). */
#include <spawn.h>

int posix_spawnp(pid_t *restrict res, const char *restrict file,
	const posix_spawn_file_actions_t *fa,
	const posix_spawnattr_t *restrict attr,
	char *const argv[restrict], char *const envp[restrict])
{
	return posix_spawn(res, file, fa, attr, argv, envp);
}
