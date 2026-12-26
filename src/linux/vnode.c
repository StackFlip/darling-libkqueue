/*
 * Copyright (c) 2009 Mark Heily <mark@heily.com>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include <fcntl.h>

#include "private.h"
#ifdef DARLING
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/ext/for-libkqueue.h>
#endif

#ifndef NDEBUG
static char *
inotify_mask_dump(uint32_t mask)
{
    static __thread char buf[1024];

#define INEVT_MASK_DUMP(attrib) \
    if (mask & attrib) \
       strcat(buf, #attrib" ");

    snprintf(buf, sizeof(buf), "mask = %d (", mask);
    INEVT_MASK_DUMP(IN_ACCESS);
    INEVT_MASK_DUMP(IN_MODIFY);
    INEVT_MASK_DUMP(IN_ATTRIB);
    INEVT_MASK_DUMP(IN_CLOSE_WRITE);
    INEVT_MASK_DUMP(IN_CLOSE_NOWRITE);
    INEVT_MASK_DUMP(IN_OPEN);
    INEVT_MASK_DUMP(IN_MOVED_FROM);
    INEVT_MASK_DUMP(IN_MOVED_TO);
    INEVT_MASK_DUMP(IN_CREATE);
    INEVT_MASK_DUMP(IN_DELETE);
    INEVT_MASK_DUMP(IN_DELETE_SELF);
    INEVT_MASK_DUMP(IN_MOVE_SELF);
    buf[strlen(buf) - 1] = ')';

    return (buf);
}

static char *
inotify_event_dump(struct inotify_event *evt)
{
    static __thread char buf[1024];

    snprintf(buf, sizeof(buf), "wd=%d mask=%s", 
            evt->wd,
            inotify_mask_dump(evt->mask));

    return (buf);
}

#endif /* !NDEBUG */


#ifdef __APPLE__
# define VNODE_MTIME(sb) ((sb)->st_mtimespec)
#else
# define VNODE_MTIME(sb) ((sb)->st_mtim)
#endif

/* Remember the state of the vnode that the next events are compared to */
static void
vnode_snapshot(struct knote *kn, const struct stat *sb)
{
    kn->data.vnode.nlink = sb->st_nlink;
    kn->data.vnode.size = sb->st_size;
    kn->data.vnode.mode = sb->st_mode;
    kn->data.vnode.uid = sb->st_uid;
    kn->data.vnode.gid = sb->st_gid;
    kn->data.vnode.mtime_sec = VNODE_MTIME(sb).tv_sec;
    kn->data.vnode.mtime_nsec = VNODE_MTIME(sb).tv_nsec;
}

/* Whether an attribute other than the link count and size changed */
static int
vnode_attrs_changed(const struct knote *kn, const struct stat *sb)
{
    return (sb->st_mode != kn->data.vnode.mode
            || sb->st_uid != kn->data.vnode.uid
            || sb->st_gid != kn->data.vnode.gid
            || VNODE_MTIME(sb).tv_sec != kn->data.vnode.mtime_sec
            || VNODE_MTIME(sb).tv_nsec != kn->data.vnode.mtime_nsec);
}

/* Changes to the entries of a watched directory */
#define IN_ENTRY_EVENTS (IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO)

/* Read every event queued on the (nonblocking) inotify descriptor into buf.
   Returns the byte count, 0 if nothing is queued, -1 on error. */
static ssize_t
read_events(char *buf, size_t len, int inofd)
{
    ssize_t n;

    for (;;) {
        n = read(inofd, buf, len);
        if (n >= 0)
            break;
        if (errno == EINTR)
            continue;
        if (errno == EAGAIN)
            return (0);
        dbg_perror("read");
        return (-1);
    }
    dbg_printf("read(2) from inotify wd: %ld bytes", (long) n);

    return (n);
}

/*
 * All the vnode knotes of a kqueue share one inotify instance: the number of
 * instances a user may have is small (fs.inotify.max_user_instances), while a
 * process may watch hundreds of vnodes. inotify has one watch per inode and
 * instance, so knotes of one inode share a watch whose mask is the union of
 * theirs; each knote drops the events it did not ask for. The events read from
 * the instance are accumulated in the knotes they belong to until they are
 * copied out. Everything here runs with the kqueue locked.
 */
static void
close_instance(struct filter *filt)
{
    if (filt->kf_inotifyfd >= 0) {
        (void) __close_for_kqueue(filt->kf_inotifyfd);
        filt->kf_inotifyfd = -1;
    }
    if (filt->kf_vnode_wakefd >= 0) {
        (void) __close_for_kqueue(filt->kf_vnode_wakefd);
        filt->kf_vnode_wakefd = -1;
    }
}

static int
open_instance(struct filter *filt)
{
    struct epoll_event ev;

    if (filt->kf_inotifyfd >= 0)
        return (0);

    filt->kf_inotifyfd = kq_internal_fd(inotify_init1(IN_NONBLOCK));
    if (filt->kf_inotifyfd < 0) {
        dbg_perror("inotify_init1(2)");
        return (-1);
    }
    filt->kf_vnode_wakefd = kq_internal_fd(eventfd(0, 0));
    if (filt->kf_vnode_wakefd < 0
            || fcntl(filt->kf_vnode_wakefd, F_SETFL, O_NONBLOCK) < 0) {
        dbg_perror("eventfd(2)");
        goto errout;
    }
    (void) fcntl(filt->kf_inotifyfd, F_SETFD, FD_CLOEXEC);
    (void) fcntl(filt->kf_vnode_wakefd, F_SETFD, FD_CLOEXEC);

    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.ptr = (void *) ((uintptr_t) filt | LINUX_EPOLL_FILTER_TAG);
    if (epoll_ctl(filter_epfd(filt), EPOLL_CTL_ADD, filt->kf_inotifyfd, &ev) < 0
            || epoll_ctl(filter_epfd(filt), EPOLL_CTL_ADD, filt->kf_vnode_wakefd, &ev) < 0) {
        dbg_perror("epoll_ctl(2)");
        goto errout;
    }

    return (0);

errout:
    close_instance(filt);
    return (-1);
}

/* A disabled knote keeps its events until it is enabled */
static void
queue_knote(struct filter *filt, struct knote *kn)
{
    if (!kn->kn_vn.queued && !(kn->kev.flags & EV_DISABLE)) {
        kn->kn_vn.queued = 1;
        TAILQ_INSERT_TAIL(&filt->kf_vnode_pending, kn, kn_vn.pending);
    }
}

static void
clear_events(struct knote *kn)
{
    kn->kn_vn.mask = 0;
    kn->kn_vn.entries = 0;
    kn->kn_vn.subdirs = 0;
    kn->kn_vn.moved_dir = 0;
}

static void
accumulate_event(struct filter *filt, struct knote *kn, const struct inotify_event *evt)
{
    if (evt->len == 0) {
        kn->kn_vn.mask |= evt->mask;
        queue_knote(filt, kn);
        return;
    }

    /* A named event is about an entry of the watched directory. Writes
       to and attribute changes of the entries are not events of the
       directory; only adding, removing and renaming entries are. */
    if (!(evt->mask & IN_ENTRY_EVENTS))
        return;
    kn->kn_vn.entries = 1;
    queue_knote(filt, kn);
    if (!(evt->mask & IN_ISDIR))
        return;

    /* Adding or removing a subdirectory changes the directory's link
       count; renaming one within the directory does not. The two
       halves of such a rename are queued next to each other. */
    if ((evt->mask & IN_MOVED_TO) && kn->kn_vn.moved_dir
            && evt->cookie == kn->kn_vn.moved_cookie) {
        kn->kn_vn.moved_dir = 0;
        return;
    }
    if (kn->kn_vn.moved_dir)
        kn->kn_vn.subdirs = 1;
    kn->kn_vn.moved_dir = 0;
    if (evt->mask & IN_MOVED_FROM) {
        kn->kn_vn.moved_dir = 1;
        kn->kn_vn.moved_cookie = evt->cookie;
    } else {
        kn->kn_vn.subdirs = 1;
    }
}

/* Events were lost: work out what changed from the vnodes themselves */
static void
recover_from_overflow(struct filter *filt)
{
    struct knote *kn;
    struct stat sb;

    TAILQ_FOREACH(kn, &filt->kf_vnode_watching, kn_vn.watching) {
        if (fstat(kn->kev.ident, &sb) < 0)
            continue;
        if (VNODE_MTIME(&sb).tv_sec != kn->data.vnode.mtime_sec
                || VNODE_MTIME(&sb).tv_nsec != kn->data.vnode.mtime_nsec
                || sb.st_size != kn->data.vnode.size)
            kn->kn_vn.mask |= IN_MODIFY;
        if (sb.st_nlink != kn->data.vnode.nlink || sb.st_mode != kn->data.vnode.mode
                || sb.st_uid != kn->data.vnode.uid || sb.st_gid != kn->data.vnode.gid)
            kn->kn_vn.mask |= IN_ATTRIB;
        if (kn->kn_vn.mask != 0)
            queue_knote(filt, kn);
    }
}

static void
raise_wake(struct filter *filt)
{
    uint64_t one = 1;

    if (!TAILQ_EMPTY(&filt->kf_vnode_pending))
        (void) write(filt->kf_vnode_wakefd, &one, sizeof(one));
}

/* Hand every event queued on the inotify instance to the knotes watching it */
void
linux_vnode_collect(struct filter *filt)
{
    char buf[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
    struct inotify_event *evt;
    struct knote *kn, *next;
    ssize_t n, off;

    if (filt->kf_inotifyfd < 0)
        return;
    while ((n = read_events(buf, sizeof(buf), filt->kf_inotifyfd)) > 0) {
        for (off = 0; off + (ssize_t) sizeof(*evt) <= n; off += sizeof(*evt) + evt->len) {
            evt = (struct inotify_event *) (buf + off);
            dbg_printf("inotify event: %s", inotify_event_dump(evt));
            if (evt->mask & IN_Q_OVERFLOW) {
                recover_from_overflow(filt);
                continue;
            }
            for (kn = TAILQ_FIRST(&filt->kf_vnode_watching); kn != NULL; kn = next) {
                next = TAILQ_NEXT(kn, kn_vn.watching);
                if (kn->kn_vn.wd != evt->wd)
                    continue;
                accumulate_event(filt, kn, evt);
                /* the kernel removed the watch; its number may be reused */
                if (evt->mask & IN_IGNORED) {
                    TAILQ_REMOVE(&filt->kf_vnode_watching, kn, kn_vn.watching);
                    kn->kn_vn.wd = -1;
                }
            }
        }
    }
    raise_wake(filt);
}

struct knote *
linux_vnode_next_pending(struct filter *filt)
{
    struct knote *kn = TAILQ_FIRST(&filt->kf_vnode_pending);

    if (kn != NULL) {
        TAILQ_REMOVE(&filt->kf_vnode_pending, kn, kn_vn.pending);
        kn->kn_vn.queued = 0;
    }
    return (kn);
}

void
linux_vnode_update_wake(struct filter *filt)
{
    uint64_t count;

    if (filt->kf_vnode_wakefd >= 0 && TAILQ_EMPTY(&filt->kf_vnode_pending))
        (void) read(filt->kf_vnode_wakefd, &count, sizeof(count));
}

void
linux_vnode_atfork(struct filter *filt)
{
    /* The child shares the parent's inotify instance: only close its
       descriptors, never remove watches from it. */
    close_instance(filt);
    TAILQ_INIT(&filt->kf_vnode_watching);
    TAILQ_INIT(&filt->kf_vnode_pending);
}

static int
evfilt_vnode_init(struct filter *filt)
{
    filt->kf_inotifyfd = -1;
    filt->kf_vnode_wakefd = -1;
    TAILQ_INIT(&filt->kf_vnode_watching);
    TAILQ_INIT(&filt->kf_vnode_pending);
    return (0);
}

static void
evfilt_vnode_destroy(struct filter *filt)
{
    close_instance(filt);
}

#ifdef DARLING
static int
linux_err_to_errno(int err)
{
    if (err == 36)
        return ENAMETOOLONG;
    if (err == 40)
        return ELOOP;
    return err;
}
#endif

/* Watches the file behind fd. The path is a host path, which the wrapper of
   libsystem_kernel would look up in the guest's file system instead. */
static int
watch_path(int inofd, const char *path, int fd, uint32_t mask)
{
#ifdef DARLING
    char proc_fd[64];
    int wd = __linux_syscall(__NR_inotify_add_watch, (long)inofd, (long)path, (long)mask, 0L, 0L, 0L);

    if (wd == -ENOENT) {
        (void) snprintf(proc_fd, sizeof(proc_fd), "/proc/self/fd/%d", fd);
        wd = __linux_syscall(__NR_inotify_add_watch, (long)inofd, (long)proc_fd, (long)mask, 0L, 0L, 0L);
    }
    if (wd < 0) {
        errno = linux_err_to_errno(-wd);
        return (-1);
    }
    return (wd);
#else
    (void) fd;
    return (inotify_add_watch(inofd, path, mask));
#endif
}

#ifdef DARLING
/*
 * A watch for only the attributes of a regular file needs no inotify instance:
 * darlingserver watches the file for all the programs that ask, and gives them
 * an eventfd to share. Nearly every simulator program watches the file for
 * simulated memory warnings this way, and a user has few inotify instances.
 * Nobody reads the eventfd, so it stays readable, and epoll reports each new
 * change as an edge. The event passes through the server, so it can arrive a
 * moment after the change. That is only for the system's own kqueues, which
 * serve dispatch sources: a program can poll its own kqueue right after a
 * change.
 */

/*
 * The count of an eventfd is how often it was raised, as nobody reads it.
 * Linux tells it without a read only here.
 */
static uint64_t
times_raised(int event)
{
    static const char name[] = "eventfd-count:";
    char buf[256], *count;
    int fd;
    long n;

    snprintf(buf, sizeof(buf), "/proc/self/fdinfo/%d", event);
    fd = __linux_syscall(__NR_openat, -100L /* AT_FDCWD */, (long)buf, 02000000L /* O_CLOEXEC */, 0L, 0L, 0L);
    if (fd < 0)
        return (0);
    n = __linux_syscall(__NR_read, (long)fd, (long)buf, (long)(sizeof(buf) - 1), 0L, 0L, 0L);
    (void) __close_for_kqueue(fd);
    buf[n < 0 ? 0 : n] = '\0';
    count = strstr(buf, name);
    return (count == NULL ? 0 : strtoull(count + sizeof(name) - 1, NULL, 16));
}

/* epoll reports at once if the event was ever raised; attributes_changed() knows whether that is news */
static int
poll_attributes(struct filter *filt, struct knote *kn)
{
    struct epoll_event ev;

    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN | EPOLLET;
    ev.data.ptr = kn;
    if (epoll_ctl(filter_epfd(filt), EPOLL_CTL_ADD, kn->kdata.kn_dupfd, &ev) < 0 && errno != EEXIST) {
        dbg_perror("epoll_ctl(2)");
        return (-1);
    }
    return (0);
}

/* Returns -1 if the caller has to watch the file itself */
static int
watch_attributes(struct filter *filt, struct knote *kn)
{
    struct stat sb;
    int event = -1;

    if (!filt->kf_kqueue->kq_internal || kn->kev.fflags != NOTE_ATTRIB
            || fstat(kn->kev.ident, &sb) < 0 || !S_ISREG(sb.st_mode))
        return (-1);
    if (_dserver_rpc_attribute_watch_4libkqueue(kn->kev.ident, &event) != 0 || event < 0)
        return (-1);
    event = kq_internal_fd(event);
    if (event < 0)
        return (-1);
    (void) fcntl(event, F_SETFD, FD_CLOEXEC);
    kn->kdata.kn_dupfd = event;
    kn->kn_vn.raised = times_raised(event);
    if (poll_attributes(filt, kn) < 0) {
        (void) __close_for_kqueue(event);
        kn->kdata.kn_dupfd = -1;
        return (-1);
    }

    return (0);
}

/* The other watchers keep the eventfd open, so closing it would not be enough for epoll */
static void
unpoll_attributes(struct filter *filt, struct knote *kn)
{
    if (kn->kdata.kn_dupfd >= 0)
        (void) epoll_ctl(filter_epfd(filt), EPOLL_CTL_DEL, kn->kdata.kn_dupfd, NULL);
}

static void
unwatch_attributes(struct filter *filt, struct knote *kn)
{
    if (kn->kdata.kn_dupfd < 0)
        return;
    unpoll_attributes(filt, kn);
    (void) __close_for_kqueue(kn->kdata.kn_dupfd);
    kn->kdata.kn_dupfd = -1;
}

/* Whether epoll reported a change that this knote did not report yet */
static void
attributes_changed(struct knote *kn)
{
    uint64_t raised;

    if (kn->kdata.kn_dupfd < 0)
        return;
    raised = times_raised(kn->kdata.kn_dupfd);
    if (raised != 0 && raised == kn->kn_vn.raised)
        return;
    kn->kn_vn.raised = raised;
    kn->kn_vn.mask |= IN_ATTRIB;
}
#else
# define watch_attributes(filt, kn) (-1)
# define poll_attributes(filt, kn) (0)
# define unpoll_attributes(filt, kn) do { } while (0)
# define unwatch_attributes(filt, kn) do { } while (0)
# define attributes_changed(kn) do { } while (0)
#endif

static int
add_watch(struct filter *filt, struct knote *kn)
{
    char path[PATH_MAX];
    uint32_t mask;
    int wd;

    if (kn->kn_vn.wd >= 0 || kn->kdata.kn_dupfd >= 0)
        return (0);
    if (watch_attributes(filt, kn) == 0)
        return (0);

    /* Convert the fd to a pathname */
    if (linux_fd_to_path(&path[0], sizeof(path), kn->kev.ident) < 0)
        return (-1);

    /* Convert the fflags to the inotify mask */
    /* Closing another descriptor for this inode is not a vnode event, so
       IN_CLOSE is not watched. */
    mask = 0;
    if (kn->kev.fflags & NOTE_DELETE)
        mask |= IN_ATTRIB | IN_DELETE_SELF;
    /* Adding, removing or renaming an entry of a directory writes to the
       directory; inotify reports those only for directories. */
    if (kn->kev.fflags & NOTE_WRITE)
        mask |= IN_MODIFY | IN_ENTRY_EVENTS;
    if (kn->kev.fflags & NOTE_EXTEND)
        mask |= IN_MODIFY;
    /* A truncation arrives as IN_MODIFY, see evfilt_vnode_copyout() */
    if (kn->kev.fflags & NOTE_ATTRIB)
        mask |= IN_ATTRIB | IN_MODIFY;
    /* A subdirectory's ".." is a link to its parent */
    if (kn->kev.fflags & NOTE_LINK)
        mask |= IN_ATTRIB | IN_ENTRY_EVENTS;
    if (kn->kev.fflags & NOTE_RENAME)
        mask |= IN_MOVE_SELF;
    /* No IN_ONESHOT: it would consume the watch on an event that copyout
       drops, while the core only deletes a one-shot knote on delivery. */
    if (mask == 0)
        mask = IN_ATTRIB; /* inotify rejects an empty mask; its events are dropped */

    if (open_instance(filt) < 0)
        return (-1);
    /* Events that happened before this registration are not its events */
    linux_vnode_collect(filt);

    dbg_printf("inotify_add_watch(2); inofd=%d, %s, path=%s",
            filt->kf_inotifyfd, inotify_mask_dump(mask), path);
    wd = watch_path(filt->kf_inotifyfd, path, kn->kev.ident, mask | IN_MASK_ADD);
    if (wd < 0) {
        dbg_perror("inotify_add_watch(2)");
        return (-1);
    }

    kn->kn_vn.wd = wd;
    TAILQ_INSERT_TAIL(&filt->kf_vnode_watching, kn, kn_vn.watching);

    return (0);
}

static void
unqueue_knote(struct filter *filt, struct knote *kn)
{
    if (kn->kn_vn.queued) {
        TAILQ_REMOVE(&filt->kf_vnode_pending, kn, kn_vn.pending);
        kn->kn_vn.queued = 0;
        linux_vnode_update_wake(filt);
    }
}

/* Queue the events that arrived while the knote was disabled */
static void
requeue_knote(struct filter *filt, struct knote *kn)
{
    if (kn->kn_vn.mask != 0 || kn->kn_vn.entries) {
        queue_knote(filt, kn);
        raise_wake(filt);
    }
}

static int
delete_watch(struct filter *filt, struct knote *kn)
{
    struct knote *other;
    int wd = kn->kn_vn.wd;

    unwatch_attributes(filt, kn);
    unqueue_knote(filt, kn);
    if (wd < 0)
        return (0);
    TAILQ_REMOVE(&filt->kf_vnode_watching, kn, kn_vn.watching);
    kn->kn_vn.wd = -1;

    TAILQ_FOREACH(other, &filt->kf_vnode_watching, kn_vn.watching) {
        if (other->kn_vn.wd == wd)
            return (0);
    }
    /* fails only if the kernel already dropped the watch */
    (void) inotify_rm_watch(filt->kf_inotifyfd, wd);

    return (0);
}

int
evfilt_vnode_copyout(struct kevent64_s *dst, struct knote *src, void *ptr UNUSED)
{
    struct stat sb;
    uint32_t mask;              /* events of the vnode itself */
    uint32_t fflags = 0;
    int entries = src->kn_vn.entries;
    int subdirs = src->kn_vn.subdirs || src->kn_vn.moved_dir;
    int attrib;
    int truncated = 0;

    attributes_changed(src);
    mask = src->kn_vn.mask;
    clear_events(src);

    kevent_int_to_64(&src->kev, dst);
    dst->data = 0;
    dst->fflags = 0;

    /* No error checking because fstat(2) should rarely fail */
    //FIXME: EINTR
    attrib = mask & IN_ATTRIB;
    if ((mask & (IN_ATTRIB | IN_MODIFY) || entries)
        && fstat(src->kev.ident, &sb) == 0) {
        if (sb.st_nlink != src->data.vnode.nlink) {
            fflags |= NOTE_LINK;
            /* inotify reports a link count change as IN_ATTRIB; it is an
               attribute change only if something else changed too */
            if (!vnode_attrs_changed(src, &sb))
                attrib = 0;
        }
        /* Removing any name of a file is an unlink() of it, while a
           directory's link count also drops when a subdirectory is
           removed */
        if (sb.st_nlink == 0
            || (!S_ISDIR(sb.st_mode) && sb.st_nlink < src->data.vnode.nlink))
            fflags |= NOTE_DELETE;
#if HAVE_NOTE_TRUNCATE
        if (sb.st_nsize == 0)
            fflags |= NOTE_TRUNCATE;
#endif
        /* A directory grows with its entries, which is reported as
           NOTE_WRITE only */
        if (!S_ISDIR(sb.st_mode) && sb.st_size > src->data.vnode.size)
            fflags |= NOTE_EXTEND;
        /* QUIRK: a truncation is reported as NOTE_ATTRIB, not NOTE_WRITE
           (kqueue(2) does not say). inotify reports it as IN_MODIFY like a
           write; a write never makes a file smaller, so a smaller file
           after IN_MODIFY was truncated. Truncations that keep or grow
           the size cannot be told apart from writes and stay NOTE_WRITE.
           A smaller file that is not empty was most likely emptied and
           written again: inotify merges the two into one IN_MODIFY. It
           gets both notes, so that no write is missed; ftruncate() to a
           smaller size other than 0 gets a NOTE_WRITE too many.
           Evidence: black-box observation on macOS 27.0.1 arm64 (tier 2):
           ftruncate() to a smaller size and open(O_TRUNC) give only
           NOTE_ATTRIB with every vnode note requested.
           Tests: test_kevent_vnode_truncate_is_attrib and
           test_kevent_vnode_write_again (test/vnode.c) */
        if (mask & IN_MODIFY && S_ISREG(sb.st_mode)
            && sb.st_size < src->data.vnode.size) {
            truncated = 1;
            if (sb.st_size > 0)
                fflags |= NOTE_WRITE | NOTE_EXTEND;
        }
        vnode_snapshot(src, &sb);
    }

    if ((mask & IN_MODIFY && !truncated) || entries)
        fflags |= NOTE_WRITE;
    if (subdirs)
        fflags |= NOTE_LINK;
    if (attrib || truncated)
        fflags |= NOTE_ATTRIB;
    if (mask & IN_MOVE_SELF)
        fflags |= NOTE_RENAME;
    if (mask & IN_DELETE_SELF)
        fflags |= NOTE_DELETE;
#ifdef NOTE_REVOKE
    /* inotify always reports an unmount, then IN_IGNORED as the watch
       goes away; IN_IGNORED itself is not reported */
    if (mask & IN_UNMOUNT)
        fflags |= NOTE_REVOKE;
#endif

    /* Report only the requested events that happened (an IN_ATTRIB may be
       seen only because inotify needs a mask, or nothing was queued) */
    dst->fflags = fflags & src->kev.fflags;
    if (dst->fflags == 0)
        dst->filter = EVFILT_DROP;

    return (0);
}

int
evfilt_vnode_knote_create(struct filter *filt, struct knote *kn)
{
    struct stat sb;

    if (fstat(kn->kev.ident, &sb) < 0) {
        dbg_puts("fstat failed");
        return (-1);
    }
    vnode_snapshot(kn, &sb);
    kn->kev.data = -1;
    kn->kn_vn.wd = -1;
    kn->kdata.kn_dupfd = -1;
    clear_events(kn);

    return (add_watch(filt, kn));
}

int
evfilt_vnode_knote_modify(struct filter *filt, struct knote *kn, 
        const struct kevent64_s *kev)
{
    /* Re-adding the registration replaces the events it watches for. Events
       that already arrived stay. libdispatch also enables a source this way,
       with the same events. */
    int same = kn->kev.fflags == kev->fflags;

    kn->kev.fflags = kev->fflags;
    if (same && (kn->kn_vn.wd >= 0 || kn->kdata.kn_dupfd >= 0))
        return (0);
    /* A disabled knote gets the new watch when it is enabled */
    if (delete_watch(filt, kn) < 0)
        return (-1);
    if (kn->kev.flags & EV_DISABLE)
        return (0);
    if (add_watch(filt, kn) < 0)
        return (-1);
    requeue_knote(filt, kn);
    return (0);
}

int
evfilt_vnode_knote_delete(struct filter *filt, struct knote *kn)
{   
    return delete_watch(filt, kn);
}

int
evfilt_vnode_knote_enable(struct filter *filt, struct knote *kn)
{
    if (kn->kdata.kn_dupfd >= 0)
        return (poll_attributes(filt, kn));
    /* The watch may have ended with the file, which is one of the events */
    if (kn->kn_vn.mask == 0 && !kn->kn_vn.entries)
        return (add_watch(filt, kn));
    requeue_knote(filt, kn);
    return (0);
}

/* A disabled registration still collects events (kqueue(2): "The filter itself
   is not disabled"). libdispatch disables a source while its handler runs. */
int
evfilt_vnode_knote_disable(struct filter *filt, struct knote *kn)
{
    unpoll_attributes(filt, kn);
    unqueue_knote(filt, kn);
    return (0);
}

const struct filter evfilt_vnode = {
    EVFILT_VNODE,
    evfilt_vnode_init,
    evfilt_vnode_destroy,
    evfilt_vnode_copyout,
    evfilt_vnode_knote_create,
    evfilt_vnode_knote_modify,
    evfilt_vnode_knote_delete,
    evfilt_vnode_knote_enable,
    evfilt_vnode_knote_disable,        
};
