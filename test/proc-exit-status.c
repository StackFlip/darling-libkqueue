/*
 * Guest regression for EVFILT_PROC NOTE_EXITSTATUS, NOTE_EXIT_DETAIL, NOTE_REAP,
 * and user NOTE_PASSINGFD / ext[] validation.
 *
 * Build against Darling's Darwin headers and execute inside Darling.
 */
#include <sys/event.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef NDEBUG
#error Assertions required
#endif

#define XSIM_TEST_NOTE_PASSINGFD 0x00100000U

static void sync_parent_ready(int pipefd[2], pid_t pid, int kq, uint32_t fflags, struct kevent64_s *out_ev)
{
	struct kevent64_s ch;
	struct timespec timeout = { 5, 0 };
	char go = 'G';

	memset(&ch, 0, sizeof(ch));
	ch.ident = (uint64_t)pid;
	ch.filter = EVFILT_PROC;
	ch.flags = EV_ADD | EV_ENABLE | EV_RECEIPT;
	ch.fflags = fflags;
	assert(kevent64(kq, &ch, 1, &ch, 1, 0, NULL) == 1);
	assert((ch.flags & EV_ERROR) && ch.data == 0);

	assert(write(pipefd[1], &go, 1) == 1);
	assert(close(pipefd[1]) == 0);

	int n = kevent64(kq, NULL, 0, out_ev, 1, 0, &timeout);
	assert(n == 1);
}

static void expect_exit_code(int code)
{
	int p[2];
	assert(pipe(p) == 0);
	pid_t pid = fork();
	assert(pid >= 0);
	if (pid == 0) {
		char b = 0;
		assert(close(p[1]) == 0);
		assert(read(p[0], &b, 1) == 1);
		_exit(code);
	}
	assert(close(p[0]) == 0);
	int kq = kqueue();
	assert(kq >= 0);

	struct kevent64_s ev;
	sync_parent_ready(p, pid, kq, NOTE_EXIT | NOTE_EXITSTATUS | NOTE_EXIT_DETAIL, &ev);
	assert((ev.fflags & NOTE_EXIT) != 0);
	assert((ev.fflags & NOTE_EXITSTATUS) != 0);
	assert((ev.fflags & NOTE_EXIT_DETAIL) == 0);
	int st = (int)ev.data;
	assert(WIFEXITED(st) && WEXITSTATUS(st) == code);

	int wst = 0;
	assert(waitpid(pid, &wst, 0) == pid);
	assert(close(kq) == 0);
}

static void expect_signal_exit(int sig)
{
	int p[2];
	assert(pipe(p) == 0);
	pid_t pid = fork();
	assert(pid >= 0);
	if (pid == 0) {
		char b = 0;
		assert(close(p[1]) == 0);
		assert(read(p[0], &b, 1) == 1);
		kill(getpid(), sig);
		pause();
		_exit(99);
	}
	assert(close(p[0]) == 0);
	int kq = kqueue();
	assert(kq >= 0);

	struct kevent64_s ev;
	sync_parent_ready(p, pid, kq, NOTE_EXIT | NOTE_EXITSTATUS, &ev);
	assert((ev.fflags & (NOTE_EXIT | NOTE_EXITSTATUS)) == (NOTE_EXIT | NOTE_EXITSTATUS));
	int st = (int)ev.data;
	assert(WIFSIGNALED(st) && WTERMSIG(st) == sig);

	int wst = 0;
	assert(waitpid(pid, &wst, 0) == pid);
	assert(close(kq) == 0);
}

static void expect_without_exitstatus(void)
{
	int p[2];
	assert(pipe(p) == 0);
	pid_t pid = fork();
	assert(pid >= 0);
	if (pid == 0) {
		char b = 0;
		assert(close(p[1]) == 0);
		assert(read(p[0], &b, 1) == 1);
		_exit(7);
	}
	assert(close(p[0]) == 0);
	int kq = kqueue();
	assert(kq >= 0);

	struct kevent64_s ev;
	sync_parent_ready(p, pid, kq, NOTE_EXIT | 0x00001000U, &ev);
	assert((ev.fflags & NOTE_EXIT) != 0);
	assert((ev.fflags & NOTE_EXITSTATUS) == 0);
	assert(ev.data == 0);

	int wst = 0;
	assert(waitpid(pid, &wst, 0) == pid);
	assert(close(kq) == 0);
}

static void expect_negative_space(void)
{
	int kq = kqueue();
	assert(kq >= 0);

	int p[2];
	assert(pipe(p) == 0);
	pid_t pid = fork();
	assert(pid >= 0);
	if (pid == 0) {
		char b = 0;
		assert(close(p[1]) == 0);
		assert(read(p[0], &b, 1) == 1);
		_exit(19);
	}
	assert(close(p[0]) == 0);

	int guard_p[2];
	assert(pipe(guard_p) == 0);

	/* 1. Reject user ext[] / NOTE_PASSINGFD spoofing without touching guard_p[0]. */
	struct kevent64_s bad;
	memset(&bad, 0, sizeof(bad));
	bad.ident = (uint64_t)pid;
	bad.filter = EVFILT_PROC;
	bad.flags = EV_ADD | EV_ENABLE;
	bad.fflags = NOTE_EXIT | XSIM_TEST_NOTE_PASSINGFD;
	bad.ext[0] = (uint64_t)guard_p[0];
	errno = 0;
	assert(kevent64(kq, &bad, 1, NULL, 0, 0, NULL) == -1);
	assert(errno == ENOTSUP);
	assert(fcntl(guard_p[0], F_GETFD) >= 0);

	/* 2. Reject NOTE_REAP truthfully. */
	memset(&bad, 0, sizeof(bad));
	bad.ident = (uint64_t)pid;
	bad.filter = EVFILT_PROC;
	bad.flags = EV_ADD | EV_ENABLE;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
	bad.fflags = NOTE_REAP;
#pragma clang diagnostic pop
	errno = 0;
	assert(kevent64(kq, &bad, 1, NULL, 0, 0, NULL) == -1);
	assert(errno == ENOTSUP);

	/* Process NOTE_SIGNAL is reserved for the separate EVFILT_SIGNAL channel. */
	bad.fflags = NOTE_EXIT | NOTE_SIGNAL;
	errno = 0;
	assert(kevent64(kq, &bad, 1, NULL, 0, 0, NULL) == -1);
	assert(errno == ENOTSUP);

	/* Also reject the second extension word, including on the receipt path. */
	bad.flags |= EV_RECEIPT;
	bad.fflags = NOTE_EXIT;
	bad.ext[1] = 1;
	assert(kevent64(kq, &bad, 1, &bad, 1, 0, NULL) == 1);
	assert((bad.flags & EV_ERROR) && bad.data == ENOTSUP);

	/* 3. User passing NOTE_PASSINGFD with ext[0] == 0 strips NOTE_PASSINGFD and does not adopt fd 0. */
	struct kevent64_s ev;
	sync_parent_ready(p, pid, kq, NOTE_EXIT | NOTE_EXITSTATUS | XSIM_TEST_NOTE_PASSINGFD, &ev);
	assert(!(ev.fflags & XSIM_TEST_NOTE_PASSINGFD));
	assert(!ev.ext[0] && !ev.ext[1]);
	int st = (int)ev.data;
	assert(WIFEXITED(st) && WEXITSTATUS(st) == 19);
	assert(close(kq) == 0);
	assert(fcntl(0, F_GETFD) >= 0);

	assert(close(guard_p[0]) == 0);
	assert(close(guard_p[1]) == 0);
	int wst = 0;
	assert(waitpid(pid, &wst, 0) == pid);
}

int main(void)
{
	alarm(30);
	expect_exit_code(0);
	expect_exit_code(42);
	expect_signal_exit(SIGKILL);
	expect_signal_exit(SIGUSR1);
	expect_without_exitstatus();
	expect_negative_space();
	puts("PASS: EVFILT_PROC exit status, signal mapping, NOTE_REAP and NOTE_PASSINGFD negative space");
	return 0;
}
