const SPIN_ROUNDS = 1 << 16;
const DIGEST_BYTES = 1 << 20;
const PHASE_MS = 25;
const MAX_STEPS = 1000;
const MAX_CLOCK_READS = 1e7;

// Single-probe ratios, 15 fresh runs each on an M1 Pro, idle / half the cores busy:
// V8 or JSC with JIT, also with one optimizing tier only: 0.03-0.49 (once 0.83) / 0.01-0.32
// V8 without optimizing compilers: 1.5-3.2 / 1.0-2.8; with no JIT: 5.0-8.7 / 1.4-8.8
// JSC with no JIT: 3.8-9.4 / 0.7-6.0
export const JIT_OFF_RATIO = 1;

let sink = 0;

const shuffle = (x: number): number => {
  x ^= x << 13;
  x ^= x >> 17;
  return x ^ (x << 5);
};

const add = (x: number, i: number): number => (x + i) | 0;

// Optimizing JITs inline both calls; interpreters pay for each one.
const spin = (rounds: number): number => {
  let x = rounds | 1;
  for (let i = 0; i < rounds; i++) {
    x = add(shuffle(x), i);
  }
  return x;
};

// A JIT speeds up the loop but not the native hash, so the ratio cancels out
// the device's speed. Starting on a clock tick keeps coarse clocks accurate,
// and a clock that stands still gives up rather than hang the page.
export const jitRatio = async (
  subtle: SubtleCrypto | undefined,
  now: () => number = () => performance.now(),
): Promise<number | null> => {
  if (typeof subtle?.digest !== "function") {
    return null;
  }

  const data = new Uint8Array(DIGEST_BYTES);
  try {
    await subtle.digest("SHA-256", data);
    sink ^= spin(SPIN_ROUNDS);

    const tick = now();
    let start = tick;
    for (let reads = 0; start === tick; reads++) {
      if (reads === MAX_CLOCK_READS) {
        return null;
      }
      start = now();
    }

    let digests = 0;
    let elapsed = 0;
    while (elapsed < PHASE_MS && digests < MAX_STEPS) {
      await subtle.digest("SHA-256", data);
      digests++;
      elapsed = now() - start;
    }
    const nativeMs = elapsed / digests;

    start += elapsed;
    let spins = 0;
    elapsed = 0;
    while (elapsed < PHASE_MS && spins < MAX_STEPS) {
      sink ^= spin(SPIN_ROUNDS);
      spins++;
      elapsed = now() - start;
    }
    return nativeMs > 0 ? elapsed / spins / nativeMs : null;
  } catch (err) {
    console.debug("anubis: JIT probe failed", err);
    return null;
  }
};

// No WebAssembly check: it can be off while the JIT is on. A high ratio is
// probed again, as the first probe may have run before the JIT compiled.
export const jitLooksOff = async (
  ratio: () => Promise<number | null> = () =>
    jitRatio(typeof crypto === "object" ? crypto.subtle : undefined),
): Promise<boolean> => {
  for (let probe = 0; probe < 2; probe++) {
    const measured = await ratio();
    console.debug("anubis: JIT probe ratio", measured);
    if (measured === null || measured < JIT_OFF_RATIO) {
      return false;
    }
  }
  return true;
};
