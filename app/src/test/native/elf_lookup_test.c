#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

#include "elf_lookup.h"

static int failures = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #cond); \
        failures++; \
    } \
} while (0)

static const char *g_wanted = NULL;

static const char *file_name(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash != NULL ? slash + 1 : path;
}

static int is_wanted(const char *name) {
    return strcmp(name, g_wanted) == 0;
}

static void check_local_lib(const char *path, const char *symbol) {
    void *handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    CHECK(handle != NULL);
    if (handle == NULL) return;

    const char *obj = NULL;
    void *found = elf_find_loaded_symbol(symbol, &obj);
    CHECK(found != NULL);
    CHECK(found == dlsym(handle, symbol));
    CHECK(obj != NULL && strcmp(file_name(obj), file_name(path)) == 0);
    if (found != NULL) {
        CHECK(((int (*)(void)) found)() == 42);
    }
    g_wanted = file_name(path);
    CHECK(elf_loaded_object_matching(is_wanted));
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <libfixture_gnu.so> <libfixture_sysv.so>\n", argv[0]);
        return 2;
    }
    check_local_lib(argv[1], "limitless_fixture_gnu");
    check_local_lib(argv[2], "limitless_fixture_sysv");
    CHECK(elf_find_loaded_symbol("limitless_fixture_missing", NULL) == NULL);
    CHECK(elf_find_loaded_symbol("limitless_no_such_symbol", NULL) == NULL);
    if (failures) return 1;
    puts("elf_lookup: all checks passed");
    return 0;
}
