/* setup.c -- port of core.make_broker and core.proc_info. */
#include "fusebox.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

void opts_init(fbx_opts *o)
{
    memset(o, 0, sizeof *o);
    o->ask = "deny";
    o->sockets = "deny";
    o->timeout = DEFAULT_TIMEOUT;
    o->rung = "auto";
    o->read_via = "auto";
    o->guard = 1;
    o->trap_exec = 1;
    o->mode = "emulate";
    o->threads = 1;
    o->fuse_threads = 1;
    o->fresh_since = -1;
}

void proc_info(int pid, procinfo *pi)
{
    char path[64], buf[2049];
    ssize_t n;
    int fd;
    memset(pi, 0, sizeof *pi);
    pi->ri.pid = pid;
    snprintf(path, sizeof path, "/proc/%d/exe", pid);
    n = readlink(path, pi->exe, sizeof pi->exe - 1);
    if (n > 0) { pi->exe[n] = 0; pi->ri.exe = pi->exe; }
    snprintf(path, sizeof path, "/proc/%d/cmdline", pid);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        n = read(fd, buf, sizeof buf - 1);
        close(fd);
        if (n >= 0) {
            sbuf e = {0};
            ssize_t i = 0;
            int words = 0;
            while (n > 0 && buf[n - 1] == 0) n--;
            buf[n] = 0;
            sb_puts(&e, "\"argv\": [");
            while (words < 16) {
                size_t l = strnlen(buf + i, (size_t)(n - i));
                if (words) sb_puts(&e, ", ");
                sb_json_strn(&e, buf + i, l);
                words++;
                i += (ssize_t)l + 1;
                if (i > n) break;
            }
            sb_putc(&e, ']');
            pi->extra = sb_take(&e);
            pi->ri.extra = pi->extra;
        }
    }
}

void procinfo_free(procinfo *pi)
{
    free(pi->extra);
    pi->extra = NULL;
}

static void push3(strvec *v, const char *p)
{
    sv_push(v, p);
    sv_pushn(v, xasprintf("%s.lock", p));
    sv_pushn(v, xasprintf("%s.tmp", p));
}

broker *make_broker(fbx_opts *o)
{
    policy_opts po;
    policy *pol = xcalloc(1, sizeof *pol);
    broker *br = xcalloc(1, sizeof *br);
    asker *ask;
    char *cfg_real = NULL;
    int unused = 0;
    size_t i;
    double timeout = 0;

    policy_opts_init(&po);
    for (i = 0; i < o->protect_write.n; i++)
        sv_push(&po.protect_write, o->protect_write.v[i]);
    if (o->config) {
        char rp[PATH_MAX];
        char *ab = path_abs(o->config);
        cfg_real = xstrdup(realpath(o->config, rp) ? rp : ab);
        push3(&po.protect_write, cfg_real);
        push3(&po.protect_write, ab);
        free(ab);
        if (!o->config_rules) {
            char *err = NULL;
            if (config_load(cfg_real, 0, &o->config_doc, &err))
                fbx_die("%s; nothing ran", err);
            o->config_rules = json_get(o->config_doc, "rules");
        }
    }
    po.write = o->write;
    po.write_native = o->write_native;
    po.protect_read = o->protect_read;
    po.read_ok = o->read_ok;
    po.connect = o->connect;
    po.extra_secrets = o->secret;
    po.store = o->policy;
    po.handoff = !o->no_handoff;
    po.connect_default = o->sockets && !strcmp(o->sockets, "ask") ? D_ASK
                                                                  : D_DENY;
    po.save_config = cfg_real && o->save_config ? cfg_real : NULL;
    po.deny_exec = o->deny_exec;
    po.ask_exec = o->ask_exec;
    policy_init(pol, &po);
    for (i = 0; i < o->deny_exec.n + o->ask_exec.n; i++) {
        const char *x = i < o->deny_exec.n ? o->deny_exec.v[i]
                                           : o->ask_exec.v[i - o->deny_exec.n];
        struct stat st;
        if (stat(x, &st) == 0 && S_ISDIR(st.st_mode))
            fbx_warn("--deny-exec/--ask-exec names programs; %s is a "
                     "directory and is not covered", x);
    }
    if (o->config_rules) unused += policy_load_rules(pol, o->config_rules);
    if (o->rules_b64) {
        size_t len;
        unsigned char *raw = b64_decode(o->rules_b64, &len);
        jval *doc = raw ? json_parse((char *)raw, len, NULL) : NULL;
        jval *rules = json_get(doc, "rules");
        free(raw);
        if (!rules)
            fbx_die("--rules-b64 is not base64 JSON with a rules list; "
                    "nothing ran");
        unused += policy_load_rules(pol, rules);
        json_free(doc);
    }
    if (unused) fbx_warn("%d rule(s) of the secure config not used here", unused);
    for (i = 0; i < pol->rule_write_roots.n; i++)
        sv_push(&o->gate, pol->rule_write_roots.v[i]);
    for (i = 0; i < pol->rule_read_roots.n; i++)
        sv_push(&o->protect_read, pol->rule_read_roots.v[i]);

    if (!strncmp(o->ask, "fd:", 3)) {
        char *end;
        long r = strtol(o->ask + 3, &end, 10), w = r;
        if (*end == ',') w = strtol(end + 1, &end, 10);
        if (*end) fbx_die("unknown --ask '%s'", o->ask);
        ask = fd_asker((int)r, (int)w);
        timeout = o->timeout;
    } else if (!strncmp(o->ask, "unix:", 5)) {
        char *c = canon(o->ask + 5);
        int fd;
        rmap_put(&pol->exact, K_CONNECT, c, D_DENY);
        free(c);
        fd = prompt_connect(o->ask + 5, o);
        ask = fd_asker(fd, fd);
        timeout = o->timeout;
    } else if (!strcmp(o->ask, "deny") || !strcmp(o->ask, "allow") ||
               !strcmp(o->ask, "log")) {
        ask = auto_asker(o->ask);
    } else {
        fbx_die("unknown --ask '%s'", o->ask);
    }
    broker_init(br, pol, ask, o->log, timeout);
    if (!strncmp(o->ask, "fd:", 3) || !strncmp(o->ask, "unix:", 5))
        fd_asker_start(ask);
    free(cfg_real);
    return br;
}
