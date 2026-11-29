/* Private to pam_rosec.c. Runs only in the detached PAM child, after all
 * application fds above stderr have been closed. No user-controlled paths
 * or executables are opened by the privileged worker. */
#include <linux/capability.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>

#define PAM_VERIFIER_FD 3

static pid_t
pidfd_pid(int fd)
{
    char path[64], target[64], info[512];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    const char expected[] = "anon_inode:[pidfd]";
    ssize_t n = readlink(path, target, sizeof(target));
    if (n != (ssize_t)(sizeof(expected) - 1) ||
        memcmp(target, expected, sizeof(expected) - 1) != 0)
        return -1;

    snprintf(path, sizeof(path), "/proc/self/fdinfo/%d", fd);
    int info_fd = open(path, O_RDONLY | O_CLOEXEC);
    if (info_fd < 0)
        return -1;
    n = read(info_fd, info, sizeof(info) - 1);
    close(info_fd);
    if (n <= 0)
        return -1;
    info[n] = '\0';
    const char *field = strstr(info, "\nPid:\t");
    if (!field)
        return -1;
    char *end;
    long pid = strtol(field + sizeof("\nPid:\t") - 1, &end, 10);
    return pid > 0 && pid <= INT_MAX && *end == '\n' ? (pid_t)pid : -1;
}

static void
serve_pam_verifier(int channel, uid_t uid)
{
    close(STDIN_FILENO);
    struct __user_cap_header_struct caps = { .version = _LINUX_CAPABILITY_VERSION_3 };
    struct __user_cap_data_struct keep[2] = {0};
    keep[CAP_TO_INDEX(CAP_SYS_PTRACE)].effective = CAP_TO_MASK(CAP_SYS_PTRACE);
    keep[CAP_TO_INDEX(CAP_SYS_PTRACE)].permitted = CAP_TO_MASK(CAP_SYS_PTRACE);

    if (prctl(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L) < 0 ||
        prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) < 0 ||
        syscall(SYS_capset, &caps, keep) < 0)
        _exit(1);
    /* The helper may retry while rosecd is starting. Bound the worker's
     * entire lifetime even if the login application blocked SIGALRM. */
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGALRM);
    signal(SIGALRM, SIG_DFL);
    sigprocmask(SIG_UNBLOCK, &signals, NULL);
    alarm(HELPER_TIMEOUT_SECS);
    for (;;) {
        unsigned char byte;
        struct iovec data = { .iov_base = &byte, .iov_len = sizeof(byte) };
        union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control;
        struct msghdr msg = { .msg_iov = &data, .msg_iovlen = 1,
            .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes) };
        if (recvmsg(channel, &msg, MSG_CMSG_CLOEXEC) != 1 ||
            (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)))
            _exit(0);
        struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
        if (!cmsg || cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS ||
            cmsg->cmsg_len != CMSG_LEN(sizeof(int)))
            _exit(1);
        int fd;
        memcpy(&fd, CMSG_DATA(cmsg), sizeof(fd));
        pid_t pid = pidfd_pid(fd);
        uint64_t identity[2] = {0, 0};
        if (pid > 0) {
            char dir[48], exe[64];
            struct stat owner, running;
            snprintf(dir, sizeof(dir), "/proc/%d", (int)pid);
            snprintf(exe, sizeof(exe), "%s/exe", dir);
            if (stat(dir, &owner) == 0 && owner.st_uid == uid &&
                stat(exe, &running) == 0 && pidfd_pid(fd) == pid) {
                identity[0] = running.st_dev;
                identity[1] = running.st_ino;
            }
        }
        close(fd);
        if (send(channel, identity, sizeof(identity), MSG_NOSIGNAL) != sizeof(identity))
            _exit(1);
    }
}

/* The socketpair is created as root and has no filesystem address. Only fd
 * 3 is inherited by the unprivileged helper. Authentication data remains on
 * stdin in that child. The privileged worker only handles process FDs. */
static int
start_pam_verifier(uid_t uid)
{
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) < 0)
        return -1;
    pid_t child = fork();
    if (child < 0) {
        close(pair[0]);
        close(pair[1]);
        return -1;
    }
    if (child == 0) {
        close(pair[0]);
        serve_pam_verifier(pair[1], uid);
        _exit(1);
    }
    close(pair[1]);
    if (pair[0] != PAM_VERIFIER_FD) {
        int result = dup2(pair[0], PAM_VERIFIER_FD);
        close(pair[0]);
        return result;
    }
    return fcntl(PAM_VERIFIER_FD, F_SETFD, 0);
}
