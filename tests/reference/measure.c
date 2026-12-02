#define _GNU_SOURCE
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

extern void probe_keygen(void), probe_encap(void), probe_decap(void);
extern void probe_select(int modified);

struct job { const char *name; void (*run)(void); };

static void *run_job(void *arg)
{
    struct job *job = arg;
    if (job->run)
        job->run();
    return NULL;
}

static void check(int error)
{
    if (error) {
        fprintf(stderr, "pthread: %s\n", strerror(error));
        exit(EXIT_FAILURE);
    }
}

/* Linux, downward-growing native stack. Read after join, with a protected
   guard page below the painted region. The empty thread measures startup. */
static void stack_probe(struct job *job)
{
    const size_t size = 256 * 1024;
    const long page = sysconf(_SC_PAGESIZE);
    if (page <= 0)
        exit(EXIT_FAILURE);
    unsigned char *base = mmap(NULL, size + page, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED || mprotect(base, page, PROT_NONE))
        exit(EXIT_FAILURE);
    unsigned char *stack = base + page;
    memset(stack, 0xa5, size);
    pthread_t thread;
    pthread_attr_t attr;
    check(pthread_attr_init(&attr));
    check(pthread_attr_setstack(&attr, stack, size));
    check(pthread_create(&thread, &attr, run_job, job));
    check(pthread_join(thread, NULL));
    check(pthread_attr_destroy(&attr));
    size_t i = 0;
    while (i < size && stack[i] == 0xa5)
        ++i;
    printf("%s observed stack including pthread startup: %zu bytes\n", job->name, size - i);
    if (munmap(base, size + page))
        exit(EXIT_FAILURE);
}

static int64_t now_ns(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &t))
        exit(EXIT_FAILURE);
    return (int64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

struct stats { double mean, m2; unsigned n; };

static void sample(struct stats *s, double ns)
{
    const double delta = ns - s->mean;
    s->mean += delta / ++s->n;
    s->m2 += delta * (ns - s->mean);
}

void measure(int pairs)
{
    struct job jobs[] = {{"empty", NULL}, {"keygen", probe_keygen},
                         {"encapsulate", probe_encap}, {"decapsulate", probe_decap}};
    for (size_t i = 0; i < sizeof jobs / sizeof jobs[0]; ++i)
        stack_probe(&jobs[i]);
    if (!pairs)
        return;
    uint32_t state = 0x39c43a27;
    struct stats classes[2] = {{0}};
    for (int i = 0; i < 256; ++i) {
        probe_select(i & 1);
        probe_decap();
    }
    for (int i = 0; i < pairs; ++i) {
        /* Randomize the order inside each balanced pair. Both classes use
           the same key, CT address and call site. Select outside timing. */
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        for (int j = 0; j < 2; ++j) {
            const int cls = (state & 1) ^ j;
            probe_select(cls);
            const int64_t start = now_ns();
            probe_decap();
            const int64_t end = now_ns();
            sample(&classes[cls], (double)(end - start));
        }
    }
    double variance = 0;
    for (int c = 0; c < 2; ++c)
        variance += classes[c].m2 / (pairs - 1) / pairs;
    if (!(variance > 0))
        exit(EXIT_FAILURE);
    printf("n/class=%d valid_ns=%.1f modified_ns=%.1f Welch_t=%.3f\n", pairs,
           classes[0].mean, classes[1].mean,
           (classes[0].mean - classes[1].mean) / sqrt(variance));
}
