/* Darwin EVFILT_SIGNAL observes process signal delivery independently of the
 * receiving thread and its public disposition. Linux signalfd steals a blocked
 * thread's signal and misses a signal handled by another unblocked thread.
 * Use an in-process server channel, notified before SIG_IGN is applied. */
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <darling/emulation/linux_premigration/ext/for-libkqueue.h>
#include <darlingserver/rpc-supplement.h>
#include "private.h"

#define XSIM_SIGNAL_CHANNEL 0x08000000U

int evfilt_signal_copyout(struct kevent64_s *dst, struct knote *src, void *ptr UNUSED)
{
    dserver_kqchan_call_notification_t notification;
    dserver_kqchan_call_proc_read_t call;
    dserver_kqchan_reply_proc_read_t reply;
    int fd = src->kdata.kn_signalfd;
    kevent_int_to_64(&src->kev, dst);
    /* Another waiter may already have drained this notification. */
    ssize_t n;
    do {
        n = recv(fd, &notification, sizeof(notification), MSG_DONTWAIT);
    } while (n < 0 && errno == EINTR);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        dst->filter = EVFILT_DROP;
        return 0;
    }
    if (n != sizeof(notification) ||
        notification.header.number != dserver_kqchan_msgnum_notification) {
        errno = EIO; return -1;
    }
    memset(&call, 0, sizeof(call));
    call.header.number = dserver_kqchan_msgnum_proc_read;
    call.header.pid = getpid();
    call.header.tid = THREAD_ID;
    if (send(fd, &call, sizeof(call), 0) != sizeof(call) ||
        recv(fd, &reply, sizeof(reply), 0) != sizeof(reply) ||
        reply.header.number != dserver_kqchan_msgnum_proc_read) {
        errno = EIO; return -1;
    }
    if (reply.header.code == 0xdead) {
        dst->filter = EVFILT_DROP; return 0;
    }
    if (reply.header.code || reply.fflags != XSIM_SIGNAL_CHANNEL || reply.data <= 0) {
        errno = EIO; return -1;
    }
    dst->fflags = 0;
    dst->data = reply.data;
    return 0;
}

static int signal_enable(struct filter *filt, struct knote *kn)
{
    struct epoll_event event;
    memset(&event, 0, sizeof(event));
    event.events = EPOLLIN;
    event.data.ptr = kn;
    int result = epoll_ctl(filter_epfd(filt), EPOLL_CTL_ADD, kn->kdata.kn_signalfd, &event);
    return result < 0 && errno == EEXIST ? 0 : result;
}

int evfilt_signal_knote_create(struct filter *filt, struct knote *kn)
{
    int fd = -1;
    kn->kdata.kn_signalfd = -1;
    if (!kn->kev.ident || kn->kev.ident >= 32) { errno = EINVAL; return -1; }
    int result = _dserver_rpc_kqchan_proc_open_4libkqueue(getpid(),
            XSIM_SIGNAL_CHANNEL | (unsigned)kn->kev.ident, &fd);
    if (result < 0) { errno = result == -12 ? ENOMEM : result == -22 ? EINVAL : EIO; return -1; }
    fd = kq_internal_fd(fd);
    kn->kdata.kn_signalfd = fd;
    kn->kev.flags |= EV_CLEAR;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 || signal_enable(filt, kn) < 0) {
        int saved = errno;
        (void)__close_for_kqueue(fd); kn->kdata.kn_signalfd = -1;
        errno = saved; return -1;
    }
    return 0;
}

int evfilt_signal_knote_modify(struct filter *filt UNUSED, struct knote *kn UNUSED,
                              const struct kevent64_s *kev UNUSED)
{
    return 0;
}

int evfilt_signal_knote_delete(struct filter *filt, struct knote *kn)
{
    int fd = kn->kdata.kn_signalfd;
    if (fd < 0) return 0;
    /* Closing also removes a disabled note from the server's listener list. */
    (void)epoll_ctl(filter_epfd(filt), EPOLL_CTL_DEL, fd, NULL);
    int result = __close_for_kqueue(fd);
    if (!result) kn->kdata.kn_signalfd = -1;
    return result;
}

int evfilt_signal_knote_enable(struct filter *filt, struct knote *kn)
{
    return signal_enable(filt, kn);
}

int evfilt_signal_knote_disable(struct filter *filt, struct knote *kn)
{
    /* Retain the subscribed channel and real counts while delivery is disabled. */
    int result = epoll_ctl(filter_epfd(filt), EPOLL_CTL_DEL, kn->kdata.kn_signalfd, NULL);
    return result < 0 && errno == ENOENT ? 0 : result;
}

const struct filter evfilt_signal = {
    EVFILT_SIGNAL, NULL, NULL, evfilt_signal_copyout,
    evfilt_signal_knote_create, evfilt_signal_knote_modify,
    evfilt_signal_knote_delete, evfilt_signal_knote_enable, evfilt_signal_knote_disable,
};
