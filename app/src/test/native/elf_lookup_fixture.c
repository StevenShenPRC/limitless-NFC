#if defined(FIXTURE_GNU)
int limitless_fixture_gnu(void) { return 42; }
#elif defined(FIXTURE_SYSV)
int limitless_fixture_sysv(void) { return 42; }
#endif

extern int limitless_fixture_missing(void);
int (*limitless_missing_ref)(void) = limitless_fixture_missing;
