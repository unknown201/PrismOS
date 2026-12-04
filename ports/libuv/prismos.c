/* libuv's platform file for PrismOS (native programs: musl on user/prism-posix, no Linux
 * layer). Copied to src/unix/prismos.c by tools/build_libuv.py; the rest of the port is
 * ports/libuv/prismos.patch. docs/proposals/2026-11-29-native-node.md, "libuv".
 *
 * What the system does not tell a program is answered UV_ENOSYS, never made up. */

#include "uv.h"
#include "internal.h"

#include <errno.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/sysinfo.h>
#include <unistd.h>

/* Nothing keeps load averages. */
void uv_loadavg(double avg[3]) {
  avg[0] = 0;
  avg[1] = 0;
  avg[2] = 0;
}

/* A program is an installed object named by its name alone; it has no path in a file
 * tree. posix_spawn takes the last part of a path as the program's name, so "/bin/<name>"
 * names this program to it (and to nothing else: no such file can be opened). */
int uv_exepath(char* buffer, size_t* size) {
  extern char* program_invocation_short_name;
  const char* name;
  size_t len;

  if (buffer == NULL || size == NULL || *size == 0)
    return UV_EINVAL;
  name = program_invocation_short_name;
  if (name == NULL || name[0] == '\0')
    return UV_ENOENT;
  len = (size_t) snprintf(buffer, *size, "/bin/%s", name);
  if (len >= *size)
    len = *size - 1;
  *size = len;
  return 0;
}

uint64_t uv_get_free_memory(void) {
  struct sysinfo info;

  if (sysinfo(&info) == 0)
    return (uint64_t) info.freeram * info.mem_unit;
  return 0;
}

uint64_t uv_get_total_memory(void) {
  struct sysinfo info;

  if (sysinfo(&info) == 0)
    return (uint64_t) info.totalram * info.mem_unit;
  return 0;
}

/* A program's memory limit is its manifest's; the program cannot read it yet. */
uint64_t uv_get_constrained_memory(void) {
  return 0;
}

uint64_t uv_get_available_memory(void) {
  return uv_get_free_memory();
}

/* The kernel does not tell a program how many pages it holds. */
int uv_resident_set_memory(size_t* rss) {
  *rss = 0;
  return UV_ENOSYS;
}

int uv_uptime(double* uptime) {
  struct timespec now;

  if (clock_gettime(CLOCK_MONOTONIC, &now))
    return UV__ERR(errno);
  *uptime = now.tv_sec + now.tv_nsec / 1e9;
  return 0;
}

/* One entry per CPU of the node. Their names, speeds and times are not told. */
int uv_cpu_info(uv_cpu_info_t** cpu_infos, int* count) {
  long n;
  long i;
  uv_cpu_info_t* infos;

  n = sysconf(_SC_NPROCESSORS_ONLN);
  if (n < 1)
    n = 1;
  infos = uv__calloc(n, sizeof(*infos));
  if (infos == NULL)
    return UV_ENOMEM;
  for (i = 0; i < n; i++) {
    infos[i].model = uv__strdup("x86_64");
    if (infos[i].model == NULL) {
      uv_free_cpu_info(infos, (int) i);
      return UV_ENOMEM;
    }
  }
  *cpu_infos = infos;
  *count = (int) n;
  return 0;
}

/* The program's interfaces are netd's to tell; not asked yet. */
int uv_interface_addresses(uv_interface_address_t** addresses, int* count) {
  *addresses = NULL;
  *count = 0;
  return UV_ENOSYS;
}
