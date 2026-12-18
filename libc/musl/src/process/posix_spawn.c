/* PrismOS: posix_spawn without fork or exec. musl's own clones the process and runs the
 * file actions and exec in the child; here there is no fork. The libc's bottom half
 * (user/prism-posix/src/proc.rs) asks procd for a new native process: the program named
 * by the last part of `path` (programs are installed by name, there is no search path),
 * as this program's principal. The file actions go to the child in its start block and
 * the child's C library carries them out before main, on the descriptors it inherits.
 *
 * Attributes: POSIX_SPAWN_SETSIGMASK, _SETSIGDEF and _RESETIDS are accepted (a new
 * process has no handlers and one identity anyway; the mask is not carried yet). Process
 * groups, sessions and scheduling are refused with ENOSYS: nothing pretends. One flag
 * is PrismOS's own, PRISM_SPAWN_DETACHED (<prism/spawn.h>): the child is marked at procd
 * as one that goes on after its parent, which any process of its tree may signal.
 * docs/proposals/2026-11-29-native-node.md, "Processes". */
#include <spawn.h>
#include <errno.h>
#include <stdlib.h>
#include "syscall.h"

/* musl's src/process/fdop.h: one file action as posix_spawn_file_actions_add* keeps it. */
#define FDOP_OPEN 3
#define FDOP_CHDIR 4
struct fdop {
	struct fdop *next, *prev;
	int cmd, fd, srcfd, oflag;
	mode_t mode;
	char path[];
};

#define PRISM_SPAWN 0x1000
/* <prism/spawn.h>; told to the bottom half above the count of actions. */
#define PRISM_SPAWN_DETACHED 0x4000

struct action {
	int cmd, fd, srcfd, oflag;
	unsigned mode;
	const char *path;
};

int posix_spawn(pid_t *restrict res, const char *restrict path,
	const posix_spawn_file_actions_t *fa,
	const posix_spawnattr_t *restrict attr,
	char *const argv[restrict], char *const envp[restrict])
{
	struct fdop *op, *last = 0;
	struct action *actions = 0;
	long count = 0, i = 0, r;
	pid_t pid = 0;

	if (attr && (attr->__flags & ~(POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_RESETIDS | PRISM_SPAWN_DETACHED)))
		return ENOSYS;
	/* The list is kept newest first; the actions are done oldest first. */
	if (fa) for (op = fa->__actions; op; op = op->next) {
		last = op;
		count++;
	}
	if (count && !(actions = malloc(count * sizeof *actions)))
		return ENOMEM;
	for (op = last; op; op = op->prev, i++) {
		actions[i].cmd = op->cmd;
		actions[i].fd = op->fd;
		actions[i].srcfd = op->srcfd;
		actions[i].oflag = op->oflag;
		actions[i].mode = op->mode;
		actions[i].path = (op->cmd == FDOP_OPEN || op->cmd == FDOP_CHDIR) ? op->path : 0;
	}
	r = __syscall(PRISM_SPAWN, &pid, path, actions, count | (attr && (attr->__flags & PRISM_SPAWN_DETACHED) ? 1L << 32 : 0), argv, envp);
	free(actions);
	if (r < 0) return -r;
	if (res) *res = pid;
	return 0;
}
