/*
   american fuzzy lop++ - trap mode queue state (Fuzzbiosis)
   ---------------------------------------------------------

   Saves, for every queue entry, everything trap mode derives from
   calibration, plus the global totals the trap scheduler averages over, so a
   restarted campaign (de-instrumentation or hang restart, or a plain
   AFL_AUTORESUME) continues without a dry run.

   Why not fastresume.bin: it is refused when the target hash changes, and in
   inproc mode the target is afl-fuzz itself, relinked by every rebuild. It
   also copies a raw slice of struct queue_entry, so any field outside
   colorized..mother is lost. This file is explicit, field by field, and
   carries no hash: in trap mode nothing saved here depends on which traps
   are still in the code (calibration could not recover it anyway: those
   traps have fired and been removed).

   Written by stop_fuzzing() (so it is the final state, after every entry has
   been added), read by afl_load_seeds() in place of the dry run.

   File: <out_dir>/.fuzzbiosis_queue_state
     header (tqs_header_t)
     queued_items x { tqs_record_t, basename of q->fname (name_len bytes) }

   Entries are matched by position and checked by file name and length. If
   queue/ no longer matches, nothing is applied and the normal dry run runs.
   Entries added after the file was written (e.g. the previous process was
   killed) get cal_failed = 1 and are calibrated by fuzz_one() when picked.
 */

#include "afl-fuzz.h"

#define TQS_FILE ".fuzzbiosis_queue_state"
#define TQS_MAGIC 0x3153514254425a46ULL /* "FZBTBQS1" */
#define TQS_VERSION 1

enum {

  TQF_WAS_FUZZED = 1 << 0,
  TQF_FAVORED = 1 << 1,
  TQF_HAS_NEW_COV = 1 << 2,
  TQF_DISABLED = 1 << 3,
  TQF_PASSED_DET = 1 << 4,
  TQF_TRIM_DONE = 1 << 5,
  TQF_TRAP_PRODUCTIVE = 1 << 6,
  TQF_IS_ASCII = 1 << 7

};

typedef struct __attribute__((packed)) {
  u64 magic;
  u32 version;
  u32 rec_size; /* sizeof(tqs_record_t): catches format drift */
  u32 count;    /* number of records                          */
  u32 reserved;

  /* scheduler totals (calculate_score_trap, trap_is_heavy_entry,
     show_init_stats -> havoc_div) */
  u64 total_cal_us;
  u64 total_cal_cycles;
  u64 trap_total_len;
  u64 total_bitmap_size;
  u64 total_bitmap_entries;
  u32 slowest_exec_ms;
  u8  trap_seen_cov;
  u8  pad[3];

} tqs_header_t;

typedef struct __attribute__((packed)) {
  u32    len;         /* check: must match the file in queue/     */
  u32    bitmap_size; /* trap: new traps found by this entry      */
  u64    exec_us;
  u64    handicap;
  u64    depth;
  u32    fuzz_level;
  u32    cal_failed;
  double perf_score;
  double weight;
  u32    flags; /* TQF_* */
  u16    name_len;
  u16    pad;

} tqs_record_t;

static const char *tqs_basename(const u8 *fn) {
  const char *s = strrchr((const char *)fn, '/');
  return s ? s + 1 : (const char *)fn;
}

/* ------------------------------------------------------------------------ */
/* Save                                                                     */
/* ------------------------------------------------------------------------ */

void trap_save_queue_state(afl_state_t *afl) {
  if (!afl->trap_mode || !afl->queued_items) { return; }

  u8 *fn = alloc_printf("%s/%s", afl->out_dir, TQS_FILE);
  u8 *tmp = alloc_printf("%s.tmp", fn);

  s32 fd = open((char *)tmp, O_WRONLY | O_CREAT | O_TRUNC, afl->perm);
  if (fd < 0) {
    WARNF("trap: cannot write '%s'", tmp);
    goto out;
  }

  FILE *f = fdopen(fd, "wb");
  if (!f) {
    close(fd);
    WARNF("trap: fdopen('%s') failed", tmp);
    goto out_unlink;
  }

  tqs_header_t h;
  memset(&h, 0, sizeof(h));
  h.magic = TQS_MAGIC;
  h.version = TQS_VERSION;
  h.rec_size = sizeof(tqs_record_t);
  h.count = afl->queued_items;
  h.total_cal_us = (u64)afl->total_cal_us;
  h.total_cal_cycles = (u64)afl->total_cal_cycles;
  h.trap_total_len = (u64)afl->trap_total_len;
  h.total_bitmap_size = (u64)afl->total_bitmap_size;
  h.total_bitmap_entries = (u64)afl->total_bitmap_entries;
  h.slowest_exec_ms = (u32)afl->slowest_exec_ms;
  h.trap_seen_cov = afl->trap_seen_cov ? 1 : 0;

  fwrite(&h, sizeof(h), 1, f);

  for (u32 i = 0; i < afl->queued_items; i++) {
    struct queue_entry *q = afl->queue_buf[i];
    const char         *name = tqs_basename(q->fname);
    size_t              nlen = strlen(name);

    if (unlikely(!nlen || nlen > 0xffff)) {
      fclose(f);
      WARNF("trap: unusable queue file name '%s', state not saved", q->fname);
      goto out_unlink;
    }

    tqs_record_t r;
    memset(&r, 0, sizeof(r));
    r.len = q->len;
    r.bitmap_size = q->bitmap_size;
    r.exec_us = q->exec_us;
    r.handicap = q->handicap;
    r.depth = q->depth;
    r.fuzz_level = q->fuzz_level;
    r.cal_failed = q->cal_failed;
    r.perf_score = q->perf_score;
    r.weight = q->weight;
    r.flags = (q->was_fuzzed ? TQF_WAS_FUZZED : 0) |
              (q->favored ? TQF_FAVORED : 0) |
              (q->has_new_cov ? TQF_HAS_NEW_COV : 0) |
              (q->disabled ? TQF_DISABLED : 0) |
              (q->passed_det ? TQF_PASSED_DET : 0) |
              (q->trim_done ? TQF_TRIM_DONE : 0) |
              (q->trap_productive ? TQF_TRAP_PRODUCTIVE : 0) |
              (q->is_ascii ? TQF_IS_ASCII : 0);
    r.name_len = (u16)nlen;

    fwrite(&r, sizeof(r), 1, f);
    fwrite(name, 1, nlen, f);
  }

  if (fflush(f) || ferror(f) || fsync(fileno(f))) {
    fclose(f);
    WARNF("trap: write error on '%s', state not saved", tmp);
    goto out_unlink;
  }

  fclose(f);

  /* Atomic: a crash mid-write leaves the previous file intact. */
  if (rename((char *)tmp, (char *)fn)) {
    WARNF("trap: cannot install '%s'", fn);
    goto out_unlink;
  }

  OKF("trap: saved queue state for %u entries.", afl->queued_items);
  goto out;

out_unlink:
  unlink((char *)tmp);
out:
  ck_free(tmp);
  ck_free(fn);
}

/* ------------------------------------------------------------------------ */
/* Load                                                                     */
/* ------------------------------------------------------------------------ */

/* Returns 1 if the queue state was applied (the caller skips the dry run),
   0 if there is nothing usable (the caller runs the dry run as usual). The
   queue is only touched once the whole file has been read and checked. */

u8 trap_load_queue_state(afl_state_t *afl) {
  if (!afl->trap_mode || !afl->in_place_resume) { return 0; }

  u8           *fn = alloc_printf("%s/%s", afl->out_dir, TQS_FILE);
  FILE         *f = fopen((char *)fn, "rb");
  tqs_record_t *recs = NULL;
  u8            ok = 0;
  char          name[0x10000];

  if (!f) {
    ACTF("trap: no saved queue state, running the dry run.");
    goto out;
  }

  tqs_header_t h;
  if (fread(&h, sizeof(h), 1, f) != 1 || h.magic != TQS_MAGIC ||
      h.version != TQS_VERSION || h.rec_size != sizeof(tqs_record_t)) {
    WARNF("trap: '%s' is not a usable queue state file, running the dry run.",
          fn);
    goto out;
  }

  if (h.count > afl->queued_items) {
    WARNF(
        "trap: queue state has %u entries but queue/ has %u, running the dry "
        "run.",
        h.count, afl->queued_items);
    goto out;
  }

  /* Pass 1: read and check everything; touch nothing. */

  recs = ck_alloc((size_t)(h.count ? h.count : 1) * sizeof(tqs_record_t));

  for (u32 i = 0; i < h.count; i++) {
    tqs_record_t *r = &recs[i];
    if (fread(r, sizeof(*r), 1, f) != 1 || !r->name_len ||
        fread(name, 1, r->name_len, f) != r->name_len) {
      WARNF("trap: queue state is truncated, running the dry run.");
      goto out;
    }

    name[r->name_len] = 0;

    struct queue_entry *q = afl->queue_buf[i];
    if (strcmp(name, tqs_basename(q->fname)) || r->len != q->len) {
      WARNF(
          "trap: queue/ changed since the state was saved (entry %u: '%s'), "
          "running the dry run.",
          i, name);
      goto out;
    }
  }

  /* Pass 2: apply. */

  for (u32 i = 0; i < h.count; i++) {
    struct queue_entry *q = afl->queue_buf[i];
    tqs_record_t       *r = &recs[i];

    q->bitmap_size = r->bitmap_size;
    q->exec_us = r->exec_us;
    q->handicap = r->handicap;
    q->depth = r->depth;
    q->fuzz_level = r->fuzz_level;
    q->cal_failed = (u8)r->cal_failed;
    q->perf_score = r->perf_score;
    q->weight = r->weight;
    q->was_fuzzed = !!(r->flags & TQF_WAS_FUZZED);
    q->favored = !!(r->flags & TQF_FAVORED);
    q->has_new_cov = !!(r->flags & TQF_HAS_NEW_COV);
    q->disabled = !!(r->flags & TQF_DISABLED);
    q->passed_det = !!(r->flags & TQF_PASSED_DET);
    q->trim_done = !!(r->flags & TQF_TRIM_DONE);
    q->trap_productive = !!(r->flags & TQF_TRAP_PRODUCTIVE);
    q->is_ascii = !!(r->flags & TQF_IS_ASCII);
  }

  /* Entries newer than the file were never calibrated: fuzz_one() does it
     when it picks them (cal_failed < CAL_CHANCES). */

  for (u32 i = h.count; i < afl->queued_items; i++) {
    afl->queue_buf[i]->cal_failed = 1;
  }

  /* Globals the trap scheduler averages over. */

  afl->total_cal_us = h.total_cal_us;
  afl->total_cal_cycles = h.total_cal_cycles;
  afl->trap_total_len = h.trap_total_len;
  afl->total_bitmap_size = h.total_bitmap_size;
  afl->total_bitmap_entries = h.total_bitmap_entries;
  afl->slowest_exec_ms = h.slowest_exec_ms;
  afl->trap_seen_cov = h.trap_seen_cov;

  /* Queue counters: recount from the flags just applied. */

  afl->active_items = 0;
  afl->disabled_items = 0;
  afl->pending_not_fuzzed = 0;
  afl->queued_with_cov = 0;
  afl->queued_favored = 0;
  afl->pending_favored = 0;

  for (u32 i = 0; i < afl->queued_items; i++) {
    struct queue_entry *q = afl->queue_buf[i];

    if (q->disabled) {
      ++afl->disabled_items;

    } else {
      ++afl->active_items;
      if (!q->was_fuzzed) { ++afl->pending_not_fuzzed; }
    }

    if (q->has_new_cov) { ++afl->queued_with_cov; }
  }

  /* favored / pending_favored / smallest_favored: cull_queue_trap()
     recomputes them from the restored exec_us, len and has_new_cov (no
     executions), and the alias table is rebuilt from the restored scores. */

  afl->score_changed = 1;
  afl->smallest_favored = -1;
  afl->reinit_table = 1;

  OKF("trap: restored queue state for %u of %u entries, no dry run needed.",
      h.count, afl->queued_items);
  ok = 1;

out:
  if (f) { fclose(f); }
  if (recs) { ck_free(recs); }
  ck_free(fn);
  return ok;
}
