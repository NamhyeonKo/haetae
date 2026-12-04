/* net.c — shared by ports and conns: parses /proc/net/tcp{,6} and maps socket inodes to processes */
#include "haetae.h"

#include <ctype.h>
#include <dirent.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void addr_str(const char *hex, int v6, char *out, size_t n, int *any, int *loop)
{
    *any = strspn(hex, "0") == strlen(hex);
    if (!v6) {
        unsigned a = (unsigned)strtoul(hex, NULL, 16);           /* little-endian */
        snprintf(out, n, "%u.%u.%u.%u", a & 255, a >> 8 & 255, a >> 16 & 255, a >> 24);
        *loop = (a & 255) == 127;
    } else if (!strncmp(hex, "0000000000000000FFFF0000", 24)) {  /* ::ffff:a.b.c.d */
        unsigned a = (unsigned)strtoul(hex + 24, NULL, 16);
        snprintf(out, n, "%u.%u.%u.%u", a & 255, a >> 8 & 255, a >> 16 & 255, a >> 24);
        *loop = (a & 255) == 127;
    } else {
        *loop = !strcmp(hex, "00000000000000000000000001000000");
        snprintf(out, n, "%s", *any ? "::" : *loop ? "::1" : "[ipv6]");
    }
}

int net_read(struct sockent **out)
{
    static const char *files[] = { "/proc/net/tcp", "/proc/net/tcp6" };
    int n = 0, cap = 64;
    struct sockent *v = malloc(cap * sizeof *v);
    for (int f = 0; f < 2 && v; f++) {
        TRACE("fopen(\"%s\") ; fgets loop", files[f]);
        FILE *fp = fopen(files[f], "r");
        if (!fp) continue;
        char line[512];
        if (!fgets(line, sizeof line, fp)) { fclose(fp); continue; }   /* header */
        while (fgets(line, sizeof line, fp)) {
            char l[40], r[40];
            struct sockent s = { .v6 = f };
            if (sscanf(line, " %*d: %39[0-9A-Fa-f]:%x %39[0-9A-Fa-f]:%x %x %*s %*s %*s %u %*d %lu",
                       l, &s.lport, r, &s.rport, &s.st, &s.uid, &s.inode) != 7) continue;
            int dummy;
            addr_str(l, f, s.lip, sizeof s.lip, &s.any, &s.loop);
            addr_str(r, f, s.rip, sizeof s.rip, &dummy, &s.rloop);
            if (n == cap) {
                struct sockent *nv = realloc(v, (cap *= 2) * sizeof *v);
                if (!nv) break;
                v = nv;
            }
            v[n++] = s;
        }
        fclose(fp);
    }
    *out = v;
    return v ? n : 0;
}

/* scan /proc/<pid>/fd socket:[inode] links once and build a table */
static struct { unsigned long inode; int pid; } *map;
static int nmap, map_built;

static void build_map(void)
{
    int cap = 256;
    map_built = 1;
    map = malloc(cap * sizeof *map);
    TRACE("opendir(\"/proc\") ; readlink(/proc/*/fd/*) for socket owners");
    DIR *d = opendir("/proc");
    struct dirent *e;
    while (map && d && (e = readdir(d))) {
        if (!isdigit((unsigned char)e->d_name[0])) continue;
        char p[300], link[64];
        snprintf(p, sizeof p, "/proc/%s/fd", e->d_name);
        DIR *fd = opendir(p);
        struct dirent *f;
        while (fd && (f = readdir(fd))) {
            snprintf(p, sizeof p, "/proc/%s/fd/%s", e->d_name, f->d_name);
            ssize_t k = readlink(p, link, sizeof link - 1);
            if (k <= 8) continue;
            link[k] = '\0';
            if (strncmp(link, "socket:[", 8)) continue;
            if (nmap == cap) {
                void *nm = realloc(map, (cap *= 2) * sizeof *map);
                if (!nm) break;
                map = nm;
            }
            map[nmap].inode = strtoul(link + 8, NULL, 10);
            map[nmap++].pid = atoi(e->d_name);
        }
        if (fd) closedir(fd);
    }
    if (d) closedir(d);
}

int net_owner(unsigned long inode, char *comm, size_t cn, char *exe, size_t en)
{
    if (!map_built) build_map();
    for (int i = 0; i < nmap; i++) {
        if (map[i].inode != inode) continue;
        char p[64];
        int pid = map[i].pid;
        snprintf(comm, cn, "?");
        snprintf(p, sizeof p, "/proc/%d/comm", pid);
        FILE *c = fopen(p, "r");
        if (c) { if (fgets(comm, (int)cn, c)) comm[strcspn(comm, "\n")] = '\0'; fclose(c); }
        snprintf(p, sizeof p, "/proc/%d/exe", pid);
        ssize_t k = readlink(p, exe, en - 1);
        exe[k > 0 ? k : 0] = '\0';
        return pid;
    }
    comm[0] = exe[0] = '\0';
    return 0;
}
