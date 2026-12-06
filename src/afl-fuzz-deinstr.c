/*
   american fuzzy lop++ - de-instrumentation for trap mode (Fuzzbiosis)
   --------------------------------------------------------------------

   Port of the de-instrumentation from the trap-based AFL fork, for the
   Fuzzbiosis build: the target is linked into afl-fuzz (src/afl-inproc.c)
   and runs in this process. There is no fork server and no separate target
   binary; new target code means a new afl-fuzz.

   The harness logs every fully retired trap id to META_DATA_FILE and every
   raised loop threshold to LOOP_THRESHOLD_FILE. At the end of a queue
   cycle, if more than DE_EDGE_MAX new edges + loop buckets have been
   reported since the last rebuild, we:

     1. run remove_edge on the IR (drops retired traps, bakes in thresholds),
     2. compile the reduced IR,
     3. bundle it with the runtime into a new libtarget.a
   (fuzzbiosis-archive.sh),
     4. relink afl-fuzz with it (afl-fuzz-relink.sh),
     5. promote the new IR, swap in the new afl-fuzz,
     6. clear the two harness files and restart on the new afl-fuzz
        (afl-fuzz-restart.c: save the trap state, stop cleanly, execv).

   Until step 6 this process keeps running its old code: the rebuild only
   writes new files. So a failed rebuild needs no recovery; fuzzing just
   goes on, and the next attempt retries the same batch.

   build.slurm writes the matching settings into output/fuzzbiosis.deinstr.env.

   Environment:
     OUTPUT_HOME          the campaign's own copy of output/ (the IR and
                          libtarget.a are rewritten in place: never share it
                          between campaigns)
     DE_IR_FILE           instrumented IR in OUTPUT_HOME (fuzzbiosis.ll)
     META_DATA_FILE       written by the harness (retired trap ids)
     LOOP_THRESHOLD_FILE  written by the harness (id,threshold)
     DE_EDGE_MAX          rebuild threshold (default 4000)
     DE_RUN_TIME_TO_START seconds before the first rebuild (default 7200)
     DE_CLANGXX           compiler for the rebuild (default clang++). Set it
                          to the build's clang++: the IR only parses with the
                          LLVM version that wrote it.
     DE_LINK_EXTRA        the rest of the archive, space separated: the
                          harness + trap runtime and the closure runtime
                          (fuzzbiosis.o track.o), as in build.slurm.
                          Libraries (-l...) belong in afl-fuzz-relink.sh.
     FUZZBIOSIS_ARCHIVE   fuzzbiosis-archive.sh (default: next to afl-fuzz)
     FUZZBIOSIS_RELINK    afl-fuzz-relink.sh (default: next to afl-fuzz)
     AFL_HANG_DEINT       what a run that hits the hard hang limit does:
                          set (not "0"): de-instrument and restart afl-fuzz;
                          unset: resume in this process, like after a crash
                          (see deinstr_on_hang). Read in trap mode even when
                          de-instrumentation itself is disabled.

   Each campaign needs its own copy of afl-fuzz as well: a rebuild replaces
   the afl-fuzz binary it runs from.

   Only active in trap mode. If anything is missing, it is disabled with a
   warning and fuzzing continues normally.

 */

#include "afl-fuzz.h"
#include <sys/wait.h>

/* afl-fuzz-restart.c */
const char *fuzzbiosis_exe_path(void);
int         fuzzbiosis_request_restart(afl_state_t *afl, u32 de_edge_max);
int         fuzzbiosis_request_hang_restart(afl_state_t *afl, u32 de_edge_max,
                                            u8 de_on);

static u32    de_edge_count;      /* new edges since last de-instrumentation  */
static u32    de_edge_loop_count; /* new loop buckets since last rebuild      */
static u32    de_edge_max = 4000; /* DE_EDGE_MAX env                          */
static u8     de_enabled;         /* config validated at startup              */
static u8     de_on;              /* start delay over / a rebuild happened    */
static u8    *de_out_home, *de_meta, *de_thr, *de_clangxx, *de_ir_file;
static time_t de_start_up;
static u8    *de_link_extra; /* DE_LINK_EXTRA: owned copy, tokenized once */
static char  *de_extra_argv[96];
static int    de_extra_argc;

static char de_archive_tool[PATH_MAX]; /* fuzzbiosis-archive.sh */
static char de_relink_tool[PATH_MAX];  /* afl-fuzz-relink.sh    */

static int de_run_time_to_start = 0;

/* Hard hangs (afl-inproc.c abandons the run with siglongjmp). */
#define DE_HANG_STREAK_MAX 3  /* hangs in a row that mean "state broken"  */
static u8  de_hang_deint;     /* AFL_HANG_DEINT: restart on every hang     */
static u32 de_hang_streak;    /* consecutive executions that hung          */
static u64 de_hang_last_exec; /* total_execs of the last hang             */

/* Run a command and wait for it. 0 on success. */

static int de_run(char *const argv[]) {
  pid_t pid = fork();
  if (pid < 0) {
    WARNF("fork() failed: %s", strerror(errno));
    return -1;
  }

  if (pid == 0) {
    execvp(argv[0], argv);
    perror(argv[0]);
    _exit(127); /* never exit() in a child */
  }

  int status;
  if (waitpid(pid, &status, 0) < 0) {
    WARNF("waitpid() failed: %s", strerror(errno));
    return -1;
  }

  if (WIFSIGNALED(status)) {
    WARNF("%s terminated by signal %d", argv[0], WTERMSIG(status));
    return -1;
  }

  return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

/* FUZZBIOSIS_ARCHIVE / FUZZBIOSIS_RELINK, or the script next to afl-fuzz. */

static int de_find_tool(char *dst, const char *env, const char *name) {
  const char *v = getenv(env);
  if (v && *v) {
    snprintf(dst, PATH_MAX, "%s", v);
  } else {
    const char *exe = fuzzbiosis_exe_path();
    const char *slash = exe ? strrchr(exe, '/') : NULL;
    if (!slash) { return -1; }
    snprintf(dst, PATH_MAX, "%.*s/%s", (int)(slash - exe), exe, name);
  }
  return access(dst, X_OK);
}

/* Read and validate the configuration once, at startup. */

void deinstr_setup(afl_state_t *afl) {
  u32 i;

  /* The counters read below (TRAP_NEW_EDGE_IDX / TRAP_NEW_LOOP_IDX) only
     exist in trap mode; in any other mode those words of the map are
     ordinary coverage and would trigger rebuilds at random. */
  if (!afl->trap_mode) { return; }

  /* Read before any early return below: it applies whether or not
     de-instrumentation is configured (e.g. reentrant_inproc). */
  {
    const char *h = getenv("AFL_HANG_DEINT");
    de_hang_deint = h && *h && strcmp(h, "0");
    OKF("Hard hangs: %s.", de_hang_deint
                               ? "de-instrument and restart (AFL_HANG_DEINT)"
                               : "resume in this process");
  }

  if (getenv("DE_EDGE_MAX")) { de_edge_max = atoi(getenv("DE_EDGE_MAX")); }

  de_out_home = (u8 *)getenv("OUTPUT_HOME");
  de_meta = (u8 *)getenv("META_DATA_FILE");
  de_thr = (u8 *)getenv("LOOP_THRESHOLD_FILE");
  de_clangxx = (u8 *)getenv("DE_CLANGXX");
  de_ir_file = (u8 *)getenv("DE_IR_FILE");

  de_run_time_to_start = 2 * 60 * 60; /* default: 2 hours */

  char *value = getenv("DE_RUN_TIME_TO_START");
  if (value) {
    int number = atoi(value);
    if (number >= 60) {
      de_run_time_to_start = number;
    } else {
      WARNF("DE_RUN_TIME_TO_START=%s is below 60 seconds - using the default.",
            value);
    }
  }

  if (!de_clangxx) {
    de_clangxx = (u8 *)"clang++";
    WARNF(
        "DE_CLANGXX not set - rebuilding with 'clang++' from PATH; it must be "
        "the LLVM version that built the IR, or every rebuild fails.");
  }

  /* Split DE_LINK_EXTRA into separate arguments once, at startup. */
  if (getenv("DE_LINK_EXTRA")) {
    de_link_extra = (u8 *)ck_strdup((u8 *)getenv("DE_LINK_EXTRA"));
    char *save = NULL;
    for (char *tok = strtok_r((char *)de_link_extra, " \t\n", &save); tok;
         tok = strtok_r(NULL, " \t\n", &save)) {
      if (de_extra_argc >=
          (int)(sizeof(de_extra_argv) / sizeof(*de_extra_argv))) {
        WARNF(
            "DE_LINK_EXTRA has too many arguments - de-instrumentation "
            "DISABLED.");
        return;
      }

      de_extra_argv[de_extra_argc++] = tok;
    }
  }

  if (!de_out_home || !de_meta || !de_thr || !de_ir_file) {
    WARNF(
        "OUTPUT_HOME / META_DATA_FILE / LOOP_THRESHOLD_FILE / DE_IR_FILE not "
        "all set - de-instrumentation DISABLED.");
    return;
  }

  /* The rebuild compiles only the IR: the harness, trap runtime and closure
     runtime (fuzzbiosis.o, track.o) must come from DE_LINK_EXTRA. */
  if (!de_extra_argc) {
    WARNF(
        "DE_LINK_EXTRA is empty (no harness or runtime to bundle) - "
        "de-instrumentation DISABLED.");
    return;
  }

  u8 *need[] = {(u8 *)"remove_edge", de_ir_file, NULL};
  for (i = 0; need[i]; i++) {
    u8 *p = alloc_printf("%s/%s", de_out_home, need[i]);
    if (access((char *)p, R_OK)) {
      WARNF("'%s' not readable - de-instrumentation DISABLED.", p);
      ck_free(p);
      return;
    }

    ck_free(p);
  }

  /* Check the files in DE_LINK_EXTRA now: a wrong path would otherwise only
     show up at the first rebuild, hours in, as a failure that repeats every
     time. Flags are not checked. */
  for (int k = 0; k < de_extra_argc; k++) {
    if (de_extra_argv[k][0] == '-') { continue; }
    if (access(de_extra_argv[k], R_OK)) {
      WARNF("DE_LINK_EXTRA: '%s' not readable - de-instrumentation DISABLED.",
            de_extra_argv[k]);
      return;
    }
  }

  if (de_find_tool(de_archive_tool, "FUZZBIOSIS_ARCHIVE",
                   "fuzzbiosis-archive.sh") ||
      de_find_tool(de_relink_tool, "FUZZBIOSIS_RELINK", "afl-fuzz-relink.sh")) {
    WARNF(
        "fuzzbiosis-archive.sh / afl-fuzz-relink.sh not found next to "
        "afl-fuzz (or FUZZBIOSIS_ARCHIVE / FUZZBIOSIS_RELINK) - "
        "de-instrumentation DISABLED.");
    return;
  }

  if (!fuzzbiosis_exe_path()) {
    WARNF(
        "path of this afl-fuzz unknown (cannot replace it) - "
        "de-instrumentation DISABLED.");
    return;
  }

  de_enabled = 1;
  de_start_up = time(NULL);

  /* Restarted after a de-instrumentation: the start delay has passed
     already, and the threshold may have been raised. */
  if (getenv("FUZZBIOSIS_DE_ON")) { de_on = 1; }
  if (getenv("FUZZBIOSIS_DE_EDGE_MAX")) {
    de_edge_max = atoi(getenv("FUZZBIOSIS_DE_EDGE_MAX"));
  }
  OKF("De-instrumentation enabled (threshold %u edges, %d extra archive args).",
      de_edge_max, de_extra_argc);
}

/* Called from fuzz_run_target() after EVERY execution (fuzzing,
   calibration, crash / timeout re-runs), while the harness's counters for
   that run are still in trace_bits. Same tally as run_target() in the old
   fork. */

void deinstr_note_run(afl_state_t *afl) {
  u32 *t = (u32 *)afl->fsrv.trace_bits;
  de_edge_count += t[TRAP_NEW_EDGE_IDX];
  de_edge_loop_count += t[TRAP_NEW_LOOP_IDX];
}

/* Rebuild. Returns 0 on success. The order of commits makes every partial
   failure harmless:
     1. remove_edge  old IR -> new_ll                          (nothing
   committed)
     2. compile      new_ll -> new_target.o                    (nothing
   committed)
     3. archive      new_target.o + DE_LINK_EXTRA -> new_lib   (nothing
   committed)
     4. relink       afl-fuzz objects + new_lib -> new_exe     (nothing
   committed)
     5. promote IR   new_ll -> DE_IR_FILE
     6. swap binary  new_exe -> this afl-fuzz (rename() works while it runs)
   The IR is the source of truth and the binary is derived from it. If step 6
   fails after step 5, this process keeps its code, the next attempt rebuilds
   from the already-reduced IR, and stale ids in the meta file are harmless.
   The archive is kept as OUTPUT_HOME/libtarget.a for reference. */

static int remove_instrumentation(void) {
  int         ret = -1;
  const char *exe = fuzzbiosis_exe_path();

  u8 *remove_edge_bin = alloc_printf("%s/remove_edge", de_out_home);
  u8 *in_ll = alloc_printf("%s/%s", de_out_home, de_ir_file);
  /* Named after the IR; keeps the .ll extension, which clang uses to pick
     the input language. */
  u8 *new_ll = alloc_printf("%s/new.%s", de_out_home, de_ir_file);
  u8 *new_obj = alloc_printf("%s/new_target.o", de_out_home);
  u8 *new_lib = alloc_printf("%s/libtarget.new.a", de_out_home);
  u8 *lib = alloc_printf("%s/libtarget.a", de_out_home);
  u8 *new_exe = alloc_printf("%s.new", exe);

  char *stage1[] = {(char *)remove_edge_bin, "-i", (char *)in_ll,  "-m",
                    (char *)de_meta,         "-o", (char *)new_ll, "-l",
                    (char *)de_thr,          NULL};

  /* Code generation only, exactly as build.slurm compiles fuzzbiosis.ll:
     the IR is already optimized and instrumented (no re-optimization, no
     duplicated traps). */
  char *stage2[] = {(char *)de_clangxx,
                    "-O3",
                    "-funroll-loops",
                    "-DNDEBUG",
                    "-fno-stack-protector",
                    "-fomit-frame-pointer",
                    "-fno-semantic-interposition",
                    "-fvisibility=hidden",
                    "-Xclang",
                    "-disable-llvm-passes",
                    "-c",
                    (char *)new_ll,
                    "-o",
                    (char *)new_obj,
                    NULL};

  /* The archive tool bundles the target with its runtime (DE_LINK_EXTRA)
     and hides every symbol but the entry points, so nothing clashes with
     afl-fuzz's own. */
  char *stage3[160];
  int   n = 0;
  stage3[n++] = de_archive_tool;
  stage3[n++] = "-o";
  stage3[n++] = (char *)new_lib;
  stage3[n++] = (char *)new_obj;
  for (int k = 0; k < de_extra_argc; k++) {
    stage3[n++] = de_extra_argv[k];
  }
  stage3[n] = NULL;

  /* afl-fuzz-relink.sh carries the link flags and the target's libraries. */
  char *stage4[] = {de_relink_tool, (char *)new_lib, (char *)new_exe, NULL};

  if (de_run(stage1)) {
    WARNF("remove_edge failed");
    goto out;
  }
  if (de_run(stage2)) {
    WARNF("compiling the reduced IR failed");
    goto out;
  }
  if (de_run(stage3)) {
    WARNF("building the target archive failed");
    goto out;
  }
  if (de_run(stage4)) {
    WARNF("relinking afl-fuzz failed");
    goto out;
  }

  /* Step 5: promote IR. If this fails nothing has changed yet. */
  if (rename((char *)new_ll, (char *)in_ll)) {
    WARNF("could not promote IR '%s'", new_ll);
    goto out;
  }

  /* Step 6: swap binary. */
  if (rename((char *)new_exe, exe)) {
    WARNF(
        "could not install '%s' (IR already promoted; next try rebuilds "
        "from it)",
        new_exe);
    goto out;
  }

  if (rename((char *)new_lib, (char *)lib)) {
    WARNF("could not keep '%s'", lib);
  }
  ret = 0;

out:
  if (ret) { /* ignore errors */
    unlink((char *)new_exe);
    unlink((char *)new_lib);
    unlink((char *)new_ll);
  }
  unlink((char *)new_obj);

  ck_free(remove_edge_bin);
  ck_free(in_ll);
  ck_free(new_ll);
  ck_free(new_obj);
  ck_free(new_lib);
  ck_free(lib);
  ck_free(new_exe);
  return ret;
}

/* Truncate a harness-written file, creating it if missing so the harness can
   always open it. The harness only writes while the target runs an input,
   and this is only called between inputs, so nothing writes meanwhile. The
   harness opened the files with O_APPEND, so its next write lands at the
   new end. */

static void clear_file(const u8 *path) {
  s32 fd = open((char *)path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) {
    /* Not fatal: with the IR chained, stale ids/thresholds are harmless
       (ids match nothing; thresholds equal what is already baked in). */
    WARNF("Unable to clear '%s'", path);
    return;
  }

  close(fd);
}

/* Rebuild, and on success clear the batch. Returns 0 on success. */

static int deinstr_rebuild(void) {
  if (remove_instrumentation()) { return -1; }

  /* The batch is now baked into the new afl-fuzz and the promoted IR. */
  clear_file(de_meta);
  clear_file(de_thr);
  de_edge_count = 0;
  de_edge_loop_count = 0;
  de_on = 1; /* a rebuild has happened */
  return 0;
}

/* Called once per completed queue cycle, from afl_advance_queue_cycle()
   (afl-main.c): a rebuild never starts in the middle of a cycle. (A cycle
   is as many queue selections as there are entries; with the weighted
   scheduler that is not "every entry once", but it is AFL++'s own unit,
   the one cycles_done counts.) The
   thresholds and the start delay still apply; when they are not met, the
   check simply waits for the next cycle. A hang restart with AFL_HANG_DEINT
   (deinstr_on_hang) is the one exception: the process must restart then. */

void maybe_deinstrument(afl_state_t *afl) {
  if (likely(!de_enabled)) { return; }

  u32 total = de_edge_count + de_edge_loop_count;

  if (total <= de_edge_max || de_edge_count < 300) {
    ACTF(
        "Cycle %llu done: %u new edges, %u loop buckets since the last "
        "rebuild (de-instrumentation at > %u, >= 300 edges).",
        afl->queue_cycle - 1, de_edge_count, de_edge_loop_count, de_edge_max);
    return;
  }

  if (!de_on) {
    time_t current_time = time(NULL);
    double difference = difftime(current_time, de_start_up);
    if (difference < de_run_time_to_start) {
      ACTF(
          "Cycle %llu done: de-instrumentation due (%u new), but the start "
          "delay has %.0f s left.",
          afl->queue_cycle - 1, total, de_run_time_to_start - difference);
      return;
    }

    de_on = 1;
  }

  ACTF("Cycle %llu done: de-instrumenting (%u new edges, %u loop buckets)...",
       afl->queue_cycle - 1, de_edge_count, de_edge_loop_count);

  if (deinstr_rebuild()) {
    /* This process still runs its old code, untouched. Meta/threshold files
       are NOT cleared, so the same batch plus anything new is retried. */
    WARNF("De-instrumentation failed, continuing with the current code.");
    de_edge_max *= 2; /* retry later with a bigger batch */
    return;
  }

  /* The new code is in the relinked afl-fuzz on disk: save the trap state,
     stop cleanly and re-execute it. */
  if (fuzzbiosis_request_restart(afl, de_edge_max)) {
    /* The rebuilt afl-fuzz is installed and takes over at the next start of
       the campaign; until then this process goes on with its old code. The
       virgin map is unchanged, so its traps are not reported again. */
    WARNF(
        "De-instrumentation done, but the restart could not be arranged - "
        "continuing with the current code.");
    return;
  }

  OKF("De-instrumentation done, restarting.");
}

/* A run hit the hard hang limit (afl-inproc.c); its input is already in
   hangs/.

   AFL_HANG_DEINT unset (default): resume in this process. The run was
   abandoned with siglongjmp, exactly like a crash: the harness sees that
   its last input was not reset (data_reset == 0) and resets the target's
   files, heap, mappings and globals before the next input. The traps the
   hung run fired are counted already (deinstr_note_run) and retired at the
   next normal de-instrumentation. If DE_HANG_STREAK_MAX executions in a row
   hang, the process state is taken to be broken (e.g. the target was cut
   off inside malloc or stdio and every later run blocks on it), and it
   falls through to the restart below.

   AFL_HANG_DEINT set: restart on every hang. Before that, retire the traps
   fired since the last rebuild (the hung run's included), ignoring the
   batch size and the start delay. If the rebuild fails or there is nothing
   to remove, the current afl-fuzz is restarted. */

void deinstr_on_hang(afl_state_t *afl) {
  u64 exec = afl->fsrv.total_execs;
  de_hang_streak = (de_hang_last_exec && exec == de_hang_last_exec + 1)
                       ? de_hang_streak + 1
                       : 1;
  de_hang_last_exec = exec;

  if (!de_hang_deint) {
    if (de_hang_streak < DE_HANG_STREAK_MAX) {
      WARNF(
          "Hang: run abandoned at the hard limit, resuming in this process "
          "(%u in a row; AFL_HANG_DEINT=1 restarts instead).",
          de_hang_streak);
      return;
    }

    WARNF(
        "Hang: %u runs in a row hit the hard limit, the process state looks "
        "broken - restarting.",
        de_hang_streak);
  }

  if (de_enabled && de_edge_count + de_edge_loop_count) {
    ACTF("Hang: de-instrumenting (%u new edges, %u loop buckets)...",
         de_edge_count, de_edge_loop_count);

    if (deinstr_rebuild()) {
      WARNF(
          "Hang: de-instrumentation failed, restarting the current afl-fuzz.");
    }
  }

  if (fuzzbiosis_request_hang_restart(afl, de_edge_max, de_on)) {
    FATAL("Hang: cannot restart, and the process is unusable after a hang");
  }
}