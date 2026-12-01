/* bwrap.h -- R1's view through the system's bubblewrap (bwrap.c). */
#ifndef FBX_BWRAP_H
#define FBX_BWRAP_H
#include <sys/types.h>

#include "sc.h"
#include "util.h"

typedef struct bw_launch bw_launch;

/* One R1 run through bwrap.  fuse: the gated directories in the order of
 * the fds bw_mount_gates returns; natives: scratch dirs bound as they
 * are; ssh: config files to shadow with a read-only copy; exec_files:
 * programs bound execute-only from one more gate, mounted last;
 * exec_probe: sentinel filename on fuse[0] tested before the filter. */
bw_launch *bw_new(char **cmd, mode_t umask, const strvec *fuse,
                  const strvec *natives, int private_pts, const strvec *ssh,
                  const strvec *exec_files, const char *exec_probe);
/* One gate per gated directory, and one for exec_files when there are
 * any, mounted on the host by fusermount3; fills fds (as many as there
 * are gates, the execute-only one last) or returns -1 with err set. */
int bw_mount_gates(bw_launch *l, int *fds, char *err, size_t n);
/* sc_launch hooks: run the stub under bwrap; drop the host mounts. */
pid_t bw_spawn(void *l, int sock, const sc_prog *prog);
void bw_release(void *l);
/* The sandbox's mount namespace once bwrap has cloned (waits up to 30 s):
 * 1 and the nsfs inode, or 0 when there is none to admit. */
int bw_ns(bw_launch *l, dev_t *dev, ino_t *ino);
void bw_close(bw_launch *l);

#endif
