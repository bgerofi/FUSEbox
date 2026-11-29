/* prompt.c -- client side of the unix-socket prompter (port of
 * prompt.connect): connect, announce ourselves, hand back the fd that
 * the fd asker then speaks the ask/answer protocol on. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "fusebox.h"

int prompt_connect(const char *path, fbx_opts *o)
{
    struct sockaddr_un sa;
    sbuf b = {0};
    char cwd[4096];
    int s, i;

    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(sa.sun_path)) {
        fbx_warn("no prompter at %s: %s", path, strerror(ENAMETOOLONG));
        exit(126);
    }
    strcpy(sa.sun_path, path);
    s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0 || connect(s, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        fbx_warn("no prompter at %s: %s", path, strerror(errno));
        exit(126);
    }
    if (!getcwd(cwd, sizeof(cwd)))
        strcpy(cwd, "/");
    sb_printf(&b, "{\"t\": \"hello\", \"pid\": %d, \"cwd\": ", (int)getpid());
    sb_json_str(&b, cwd);
    sb_puts(&b, ", \"argv\": [");
    for (i = 0; i < o->ncmd; i++) {
        if (i)
            sb_puts(&b, ", ");
        sb_json_str(&b, o->cmd[i]);
    }
    sb_puts(&b, "]}\n");
    if (write_all(s, b.p, b.n) < 0) {
        fbx_warn("no prompter at %s: %s", path, strerror(errno));
        exit(126);
    }
    sb_free(&b);
    return s;
}
