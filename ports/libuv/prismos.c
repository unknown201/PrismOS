/* libuv's platform file for PrismOS (native programs: musl on user/prism-posix, no Linux
 * layer). Copied to src/unix/prismos.c by tools/build_libuv.py; the rest of the port is
 * ports/libuv/prismos.patch. docs/proposals/2026-11-29-native-node.md, "libuv".
 *
 * What the system does not tell a program is answered UV_ENOSYS, never made up. */

#include "uv.h"
#include "internal.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/resource.h>
#include <sys/sysinfo.h>
#include <time.h>
#include <unistd.h>

/* --- the event loop: epoll ------------------------------------------------------------
 *
 * PrismOS's C library has epoll over netd's watch sets and its own pipes, socket pairs,
 * eventfds and timers. This is libuv's Linux loop without io_uring: one epoll instance a
 * loop, level-triggered, each watcher's descriptor registered with its event mask. */

/* An epoll call that cannot fail did: say which, then end as libuv's loops do. */
static void uv__prismos_fatal(const char* what, int fd) {
  fprintf(stderr, "libuv: %s on descriptor %d failed: %s\n", what, fd, strerror(errno));
  abort();
}

struct uv__invalidate {
  struct epoll_event* events;
  int nfds;
};

int uv__platform_loop_init(uv_loop_t* loop) {
  loop->prismos_inv = NULL;
  loop->backend_fd = epoll_create1(O_CLOEXEC);
  if (loop->backend_fd == -1)
    return UV__ERR(errno);
  return 0;
}

static void uv__prismos_watches_delete(uv_loop_t* loop);

void uv__platform_loop_delete(uv_loop_t* loop) {
  uv__prismos_watches_delete(loop);
  if (loop->backend_fd != -1) {
    uv__close(loop->backend_fd);
    loop->backend_fd = -1;
  }
}

/* There is no fork. */
int uv__io_fork(uv_loop_t* loop) {
  (void) loop;
  return UV_ENOSYS;
}

void uv__platform_invalidate_fd(uv_loop_t* loop, int fd) {
  struct uv__invalidate* inv;
  struct epoll_event dummy;
  int i;

  inv = loop->prismos_inv;
  if (inv != NULL)
    for (i = 0; i < inv->nfds; i++)
      if (inv->events[i].data.fd == fd)
        inv->events[i].data.fd = -1;

  if (loop->backend_fd >= 0) {
    memset(&dummy, 0, sizeof(dummy));
    epoll_ctl(loop->backend_fd, EPOLL_CTL_DEL, fd, &dummy);
  }
}

/* Can the descriptor be waited on? (A file in the store cannot: EPERM, as on Linux.) */
int uv__io_check_fd(uv_loop_t* loop, int fd) {
  struct epoll_event e;
  int rc;

  memset(&e, 0, sizeof(e));
  e.events = POLLIN;
  e.data.fd = -1;

  rc = 0;
  if (epoll_ctl(loop->backend_fd, EPOLL_CTL_ADD, fd, &e))
    if (errno != EEXIST)
      rc = UV__ERR(errno);

  if (rc == 0)
    if (epoll_ctl(loop->backend_fd, EPOLL_CTL_DEL, fd, &e))
      uv__prismos_fatal("EPOLL_CTL_DEL after a trial add", fd);

  return rc;
}

void uv__io_poll(uv_loop_t* loop, int timeout) {
  uv__loop_internal_fields_t* lfields;
  struct epoll_event events[1024];
  struct uv__invalidate inv;
  struct epoll_event* pe;
  struct epoll_event e;
  int real_timeout;
  struct uv__queue* q;
  uv__io_t* w;
  sigset_t* sigmask;
  sigset_t sigset;
  uint64_t base;
  int have_signals;
  int nevents;
  int epollfd;
  int count;
  int nfds;
  int fd;
  int op;
  int i;
  int user_timeout;
  int reset_timeout;

  lfields = uv__get_internal_fields(loop);

  sigmask = NULL;
  if (loop->flags & UV_LOOP_BLOCK_SIGPROF) {
    sigemptyset(&sigset);
    sigaddset(&sigset, SIGPROF);
    sigmask = &sigset;
  }

  assert(timeout >= -1);
  base = loop->time;
  count = 48;
  real_timeout = timeout;

  if (lfields->flags & UV_METRICS_IDLE_TIME) {
    reset_timeout = 1;
    user_timeout = timeout;
    timeout = 0;
  } else {
    reset_timeout = 0;
    user_timeout = 0;
  }

  epollfd = loop->backend_fd;
  memset(&e, 0, sizeof(e));

  while (!uv__queue_empty(&loop->watcher_queue)) {
    q = uv__queue_head(&loop->watcher_queue);
    w = uv__queue_data(q, uv__io_t, watcher_queue);
    uv__queue_remove(q);
    uv__queue_init(q);

    op = EPOLL_CTL_MOD;
    if (w->events == 0)
      op = EPOLL_CTL_ADD;

    w->events = w->pevents;
    e.events = w->pevents;
    e.data.fd = w->fd;
    fd = w->fd;

    if (!epoll_ctl(epollfd, op, fd, &e))
      continue;

    if (op != EPOLL_CTL_ADD || errno != EEXIST)
      uv__prismos_fatal(op == EPOLL_CTL_ADD ? "EPOLL_CTL_ADD" : "EPOLL_CTL_MOD", fd);

    /* A descriptor that was watched before: update its event mask. */
    if (epoll_ctl(epollfd, EPOLL_CTL_MOD, fd, &e))
      uv__prismos_fatal("EPOLL_CTL_MOD after EEXIST", fd);
  }

  inv.events = events;
  inv.nfds = -1;

  for (;;) {
    if (loop->nfds == 0)
      break;

    uv__io_poll_prepare(loop, NULL, timeout);
    nfds = epoll_pwait(epollfd, events, ARRAY_SIZE(events), timeout, sigmask);
    uv__io_poll_check(loop, NULL);

    if (nfds == -1)
      assert(errno == EINTR);
    else if (nfds == 0)
      /* An unlimited wait returns only with events or a signal. */
      assert(timeout != -1);

    if (nfds == 0 || nfds == -1) {
      if (reset_timeout != 0) {
        timeout = user_timeout;
        reset_timeout = 0;
      } else if (nfds == 0) {
        return;
      }
      goto update_timeout;
    }

    have_signals = 0;
    nevents = 0;

    inv.nfds = nfds;
    loop->prismos_inv = &inv;

    for (i = 0; i < nfds; i++) {
      pe = events + i;
      fd = pe->data.fd;

      /* Invalidated by uv__platform_invalidate_fd. */
      if (fd == -1)
        continue;

      assert(fd >= 0);
      assert((unsigned) fd < loop->nwatchers);

      w = loop->watchers[fd];

      if (w == NULL) {
        /* No longer watched: disarm it. */
        epoll_ctl(epollfd, EPOLL_CTL_DEL, fd, pe);
        continue;
      }

      pe->events &= w->pevents | POLLERR | POLLHUP;

      /* Only an error or a hang-up: add what the watcher waits for, so that its read
       * or write meets the error in the usual way (as libuv's Linux loop does). */
      if (pe->events == POLLERR || pe->events == POLLHUP)
        pe->events |=
          w->pevents & (POLLIN | POLLOUT | UV__POLLRDHUP | UV__POLLPRI);

      if (pe->events != 0) {
        /* Signal watchers (and with them child watchers) run last. */
        if (w == &loop->signal_io_watcher) {
          have_signals = 1;
        } else {
          uv__metrics_update_idle_time(loop);
          uv__io_cb(loop, w, pe->events);
        }
        nevents++;
      }
    }

    uv__metrics_inc_events(loop, nevents);
    if (reset_timeout != 0) {
      timeout = user_timeout;
      reset_timeout = 0;
      uv__metrics_inc_events_waiting(loop, nevents);
    }

    if (have_signals != 0) {
      uv__metrics_update_idle_time(loop);
      uv__signal_event(loop, &loop->signal_io_watcher, POLLIN);
    }

    loop->prismos_inv = NULL;

    if (have_signals != 0)
      break;

    if (nevents != 0) {
      if (nfds == ARRAY_SIZE(events) && --count != 0) {
        /* More may be waiting: ask again without sleeping. */
        timeout = 0;
        continue;
      }
      break;
    }

update_timeout:
    if (timeout == 0)
      break;

    if (timeout == -1)
      continue;

    assert(timeout > 0);

    real_timeout -= (loop->time - base);
    if (real_timeout <= 0)
      break;

    timeout = real_timeout;
  }
}

uint64_t uv__hrtime(uv_clocktype_t type) {
  struct timespec t;

  (void) type;
  if (clock_gettime(CLOCK_MONOTONIC, &t))
    abort();
  return t.tv_sec * (uint64_t) 1e9 + t.tv_nsec;
}

/* --- what the system tells a program ---------------------------------------------- */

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

/* The loopback interface, which every program with a network has. The program's own
 * interface is netd's to tell and is not listed yet: nothing asks netd for its prefix.
 * (An error here would make Node's os.networkInterfaces() throw.) */
int uv_interface_addresses(uv_interface_address_t** addresses, int* count) {
  uv_interface_address_t* lo;

  *addresses = NULL;
  *count = 0;
  lo = uv__calloc(1, sizeof(*lo));
  if (lo == NULL)
    return UV_ENOMEM;
  lo->name = uv__strdup("lo");
  if (lo->name == NULL) {
    uv__free(lo);
    return UV_ENOMEM;
  }
  lo->is_internal = 1;
  lo->address.address4.sin_family = AF_INET;
  lo->address.address4.sin_addr.s_addr = htonl(0x7f000001);
  lo->netmask.netmask4.sin_family = AF_INET;
  lo->netmask.netmask4.sin_addr.s_addr = htonl(0xff000000);
  *addresses = lo;
  *count = 1;
  return 0;
}

/* --- watching files: inotify ----------------------------------------------------------
 *
 * The C library's inotify (the store's change notices), as libuv's Linux port uses it:
 * one instance a loop, made at the first watch. What a loop watches is kept here, not in
 * the loop or the handle: this port adds no field to either. A recursive watch is not
 * built (UV_ENOSYS), as on Linux, where Node walks the tree itself. */

struct uv__prismos_watch {
  struct uv__prismos_watch* next;
  uv_fs_event_t* handle;
  int wd;
};

struct uv__prismos_watches {
  struct uv__prismos_watches* next;
  uv_loop_t* loop;
  uv__io_t io;
  int fd;
  struct uv__prismos_watch* list;
};

static pthread_mutex_t uv__prismos_watches_lock = PTHREAD_MUTEX_INITIALIZER;
static struct uv__prismos_watches* uv__prismos_watches_all;

/* The loop's watches (made when `make` and there are none yet). A loop's own are only
 * touched on its thread; the lock is for the list of loops. */
static struct uv__prismos_watches* uv__prismos_watches_of(uv_loop_t* loop, int make) {
  struct uv__prismos_watches* w;

  pthread_mutex_lock(&uv__prismos_watches_lock);
  for (w = uv__prismos_watches_all; w != NULL && w->loop != loop; w = w->next) {}
  if (w == NULL && make) {
    w = uv__calloc(1, sizeof(*w));
    if (w != NULL) {
      w->loop = loop;
      w->fd = -1;
      w->next = uv__prismos_watches_all;
      uv__prismos_watches_all = w;
    }
  }
  pthread_mutex_unlock(&uv__prismos_watches_lock);
  return w;
}

static void uv__prismos_watches_delete(uv_loop_t* loop) {
  struct uv__prismos_watches** at;
  struct uv__prismos_watches* w;
  struct uv__prismos_watch* e;

  pthread_mutex_lock(&uv__prismos_watches_lock);
  for (at = &uv__prismos_watches_all; *at != NULL && (*at)->loop != loop; at = &(*at)->next) {}
  w = *at;
  if (w != NULL)
    *at = w->next;
  pthread_mutex_unlock(&uv__prismos_watches_lock);
  if (w == NULL)
    return;
  if (w->fd != -1)
    uv__close(w->fd);
  while ((e = w->list) != NULL) {
    w->list = e->next;
    uv__free(e);
  }
  uv__free(w);
}

void uv__inotify_read(uv_loop_t* loop, uv__io_t* dummy, unsigned int events) {
  struct uv__prismos_watches* w;
  struct uv__prismos_watch* e;
  const struct inotify_event* ev;
  uv_fs_event_t* handles[64];
  char buf[4096];
  const char* p;
  ssize_t size;
  int count;
  int i;

  (void) dummy;
  w = uv__prismos_watches_of(loop, 0);
  if (w == NULL || w->fd == -1)
    return;
  for (;;) {
    do
      size = read(w->fd, buf, sizeof(buf));
    while (size == -1 && errno == EINTR);
    if (size <= 0)
      break;
    for (p = buf; p < buf + size; p += sizeof(*ev) + ev->len) {
      ev = (const struct inotify_event*) p;
      events = 0;
      if (ev->mask & (IN_ATTRIB | IN_MODIFY))
        events |= UV_CHANGE;
      if (ev->mask & ~(IN_ATTRIB | IN_MODIFY))
        events |= UV_RENAME;
      /* A callback may stop any handle: those of this watch are noted first, and each
       * is told only if it is still watching then. */
      count = 0;
      for (e = w->list; e != NULL && count < 64; e = e->next)
        if (e->wd == ev->wd)
          handles[count++] = e->handle;
      for (i = 0; i < count; i++) {
        for (e = w->list; e != NULL && !(e->handle == handles[i] && e->wd == ev->wd); e = e->next) {}
        if (e != NULL)
          e->handle->cb(e->handle, ev->len ? (const char*) (ev + 1) : uv__basename_r(e->handle->path), events, 0);
      }
    }
  }
}

int uv_fs_event_init(uv_loop_t* loop, uv_fs_event_t* handle) {
  uv__handle_init(loop, (uv_handle_t*) handle, UV_FS_EVENT);
  return 0;
}

int uv_fs_event_start(uv_fs_event_t* handle, uv_fs_event_cb cb, const char* path, unsigned int flags) {
  struct uv__prismos_watches* w;
  struct uv__prismos_watch* e;
  int err;
  int fd;

  if (uv__is_active(handle))
    return UV_EINVAL;
  if (flags & UV_FS_EVENT_RECURSIVE)
    return UV_ENOSYS;
  w = uv__prismos_watches_of(handle->loop, 1);
  if (w == NULL)
    return UV_ENOMEM;
  if (w->fd == -1) {
    fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (fd < 0)
      return UV__ERR(errno);
    err = uv__io_init_start(handle->loop, &w->io, UV__INOTIFY_READ, fd, POLLIN);
    if (err) {
      uv__close(fd);
      return err;
    }
    w->fd = fd;
  }
  e = uv__malloc(sizeof(*e));
  handle->path = uv__strdup(path);
  if (e == NULL || handle->path == NULL) {
    uv__free(e);
    uv__free(handle->path);
    handle->path = NULL;
    return UV_ENOMEM;
  }
  e->wd = inotify_add_watch(w->fd, path, IN_ATTRIB | IN_CREATE | IN_MODIFY | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF | IN_MOVED_FROM | IN_MOVED_TO);
  if (e->wd == -1) {
    err = UV__ERR(errno);
    uv__free(e);
    uv__free(handle->path);
    handle->path = NULL;
    return err;
  }
  e->handle = handle;
  e->next = w->list;
  w->list = e;
  handle->cb = cb;
  uv__handle_start(handle);
  return 0;
}

int uv_fs_event_stop(uv_fs_event_t* handle) {
  struct uv__prismos_watches* w;
  struct uv__prismos_watch** at;
  struct uv__prismos_watch* e;
  struct uv__prismos_watch* other;

  if (!uv__is_active(handle))
    return 0;
  w = uv__prismos_watches_of(handle->loop, 0);
  assert(w != NULL);
  for (at = &w->list; *at != NULL && (*at)->handle != handle; at = &(*at)->next) {}
  e = *at;
  assert(e != NULL);
  *at = e->next;
  /* The same path watched twice is one watch of the instance: it goes with its last. */
  for (other = w->list; other != NULL && other->wd != e->wd; other = other->next) {}
  if (other == NULL)
    inotify_rm_watch(w->fd, e->wd);
  uv__free(e);
  uv__free(handle->path);
  handle->path = NULL;
  uv__handle_stop(handle);
  return 0;
}

void uv__fs_event_close(uv_fs_event_t* handle) {
  uv_fs_event_stop(handle);
}
