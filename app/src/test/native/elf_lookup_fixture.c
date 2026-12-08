extern int limitless_fixture_missing(void) __attribute__((weak));

#if defined(FIXTURE_GNU)
int limitless_fixture_gnu(void) {
    return limitless_fixture_missing ? limitless_fixture_missing() : 42;
}
#elif defined(FIXTURE_SYSV)
int limitless_fixture_sysv(void) {
    return limitless_fixture_missing ? limitless_fixture_missing() : 42;
}
#endif
