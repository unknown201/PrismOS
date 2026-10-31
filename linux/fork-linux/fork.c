/* fork-linux: the Milestone 4e test for threads and processes under linuxd.
 * Threads share a counter under a mutex; a forked child exits with a status the parent
 * collects; a second child re-executes this program through /proc/self/exe; a third is
 * killed with SIGTERM; finally waitpid reports ECHILD. */
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static long counter;

static void *worker(void *arg) {
    long id = (long)arg;
    for (int i = 0; i < 100000; i++) {
        pthread_mutex_lock(&lock);
        counter++;
        pthread_mutex_unlock(&lock);
    }
    return (void *)(id * 10);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "child") == 0) {
        printf("exec child: pid=%d ppid=%d argv[2]=%s\n", (int)getpid(), (int)getppid(), argc > 2 ? argv[2] : "(none)");
        return 5;
    }
    printf("fork-linux: pid %d, %d threads\n", (int)getpid(), 4);

    pthread_t th[4];
    for (long i = 0; i < 4; i++) {
        if (pthread_create(&th[i], NULL, worker, (void *)i)) {
            perror("pthread_create");
            return 1;
        }
    }
    long sum = 0;
    for (int i = 0; i < 4; i++) {
        void *r;
        pthread_join(th[i], &r);
        sum += (long)r;
    }
    printf("threads: counter=%ld (expect 400000), join sum=%ld (expect 60)\n", counter, sum);

    pid_t p = fork();
    if (p < 0) {
        perror("fork");
        return 1;
    }
    if (p == 0) {
        printf("forked child: pid=%d ppid=%d sees counter=%ld\n", (int)getpid(), (int)getppid(), counter);
        counter = -1;
        _exit(42);
    }
    int st = 0;
    pid_t w = waitpid(p, &st, 0);
    printf("parent: waited pid=%d (fork returned %d) exited=%d status=%d, counter still %ld\n", (int)w, (int)p, WIFEXITED(st),
           WEXITSTATUS(st), counter);

    p = fork();
    if (p == 0) {
        char *args[] = {"fork-linux", "child", "via-execve", NULL};
        execv("/proc/self/exe", args);
        perror("execv");
        _exit(99);
    }
    w = waitpid(p, &st, 0);
    printf("parent: exec child %d exited=%d status=%d\n", (int)w, WIFEXITED(st), WEXITSTATUS(st));

    p = fork();
    if (p == 0) {
        pause();
        _exit(0);
    }
    usleep(100000);
    kill(p, SIGTERM);
    w = waitpid(p, &st, 0);
    printf("parent: killed child %d signaled=%d sig=%d\n", (int)w, WIFSIGNALED(st), WTERMSIG(st));

    int r = waitpid(-1, &st, 0);
    printf("no more children: waitpid=%d errno=%d (ECHILD=%d)\n", r, errno, ECHILD);
    return 0;
}
