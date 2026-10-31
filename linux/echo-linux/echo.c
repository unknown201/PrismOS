/* A small epoll echo server (static musl), the shape nginx has: a non-blocking listening
 * socket, accept4, edge-triggered epoll, read until EAGAIN, write back. `echo-linux [port]`. */
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
    int port = argc > 1 ? atoi(argv[1]) : 80;
    int ls = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (ls < 0) { perror("socket"); return 1; }
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(ls, (struct sockaddr *)&sa, sizeof sa) < 0) { perror("bind"); return 1; }
    if (listen(ls, 8) < 0) { perror("listen"); return 1; }
    int ep = epoll_create1(0);
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = ls };
    epoll_ctl(ep, EPOLL_CTL_ADD, ls, &ev);
    printf("echo-linux: listening on port %d\n", port);
    fflush(stdout);
    char buf[2048];
    int served = 0;
    for (;;) {
        struct epoll_event evs[16];
        int n = epoll_wait(ep, evs, 16, 10000);
        if (n < 0) { perror("epoll_wait"); return 1; }
        if (n == 0) { printf("echo-linux: idle (%d served)\n", served); fflush(stdout); continue; }
        for (int i = 0; i < n; i++) {
            int fd = evs[i].data.fd;
            if (fd == ls) {
                for (;;) {
                    struct sockaddr_in peer; socklen_t pl = sizeof peer;
                    int c = accept4(ls, (struct sockaddr *)&peer, &pl, SOCK_NONBLOCK);
                    if (c < 0) { if (errno != EAGAIN) perror("accept4"); break; }
                    unsigned ip = ntohl(peer.sin_addr.s_addr);
                    printf("echo-linux: connection from %u.%u.%u.%u:%u (fd %d)\n", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255, ntohs(peer.sin_port), c);
                    fflush(stdout);
                    struct epoll_event cev = { .events = EPOLLIN | EPOLLRDHUP | EPOLLET, .data.fd = c };
                    epoll_ctl(ep, EPOLL_CTL_ADD, c, &cev);
                }
                continue;
            }
            for (;;) {
                ssize_t r = read(fd, buf, sizeof buf);
                if (r > 0) {
                    if (strncmp(buf, "quit", 4) == 0) { printf("echo-linux: quit requested\n"); fflush(stdout); return 0; }
                    ssize_t off = 0;
                    while (off < r) {
                        ssize_t w = write(fd, buf + off, r - off);
                        if (w < 0) { if (errno == EAGAIN) continue; break; }
                        off += w;
                    }
                    continue;
                }
                if (r == 0 || (evs[i].events & (EPOLLRDHUP | EPOLLHUP | EPOLLERR))) {
                    printf("echo-linux: fd %d closed\n", fd);
                    fflush(stdout);
                    epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL);
                    close(fd);
                    served++;
                    break;
                }
                if (errno == EAGAIN) break;
                perror("read");
                close(fd);
                break;
            }
        }
    }
}
