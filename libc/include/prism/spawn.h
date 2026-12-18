/* What posix_spawn takes on PrismOS beyond POSIX.
 *
 * A detached child: one that is meant to go on when the process that starts it has
 * ended (Node's `detached: true`, libuv's UV_PROCESS_DETACHED). There are no sessions
 * and no process groups here, so POSIX_SPAWN_SETSID and setsid() stay refused; this
 * is the part of them that means something:
 *
 *   - it is not asked to leave when its parent ends, like any child (only the end of a
 *     tree's first process, which is the end of its workload or command, ends a tree);
 *   - any process of its tree may signal it with kill(), not only its parent, since
 *     the parent is expected to be gone;
 *   - it still ends with its workload: nothing leaves a tree.
 *
 * docs/proposals/2026-11-29-native-node.md, "Detached children". */
#ifndef PRISM_SPAWN_H
#define PRISM_SPAWN_H

#include <spawn.h>

/* A flag beside the POSIX_SPAWN_* ones, which posix_spawnattr_setflags does not take
 * (and resets): set it after the last posix_spawnattr_setflags. */
#define PRISM_SPAWN_DETACHED 0x4000

static inline int prism_spawnattr_setdetached(posix_spawnattr_t *attr, int detached)
{
	if (detached) attr->__flags |= PRISM_SPAWN_DETACHED;
	else attr->__flags &= ~PRISM_SPAWN_DETACHED;
	return 0;
}

#endif
