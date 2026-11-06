import { expect, test } from "bun:test";
import { JIT_OFF_RATIO, jitLooksOff, jitRatio } from "./jit";

console.debug = () => {};

const probes = (...ratios: (number | null)[]) => {
  const calls: number[] = [];
  const next = async () => {
    calls.push(ratios.length);
    return ratios.shift() ?? null;
  };
  return { next, calls };
};

test("two high ratios mean JIT off", async () => {
  const { next } = probes(JIT_OFF_RATIO * 3, JIT_OFF_RATIO * 2);
  expect(await jitLooksOff(next)).toBe(true);
});

test("a second probe overrules a first that ran before the JIT warmed up", async () => {
  const { next } = probes(JIT_OFF_RATIO * 3, JIT_OFF_RATIO / 5);
  expect(await jitLooksOff(next)).toBe(false);
});

test("a low ratio needs no second probe", async () => {
  const { next, calls } = probes(JIT_OFF_RATIO / 5, JIT_OFF_RATIO * 3);
  expect(await jitLooksOff(next)).toBe(false);
  expect(calls).toHaveLength(1);
});

test("no WebCrypto means no probe and no hint", async () => {
  expect(await jitRatio(undefined)).toBeNull();
  expect(await jitLooksOff(() => jitRatio(undefined))).toBe(false);
});

test("a failing digest means no probe", async () => {
  const subtle = {
    digest: () => Promise.reject(new Error("unsupported")),
  } as unknown as SubtleCrypto;
  expect(await jitRatio(subtle)).toBeNull();
});

test("a clock that stands still gives up instead of hanging", async () => {
  expect(await jitRatio(crypto.subtle, () => 0)).toBeNull();
});

test("this runtime with its JIT is detected as on", async () => {
  expect(await jitLooksOff()).toBe(false);
});

test("a 16 ms clock still measures a JIT as on", async () => {
  const coarse = () => Math.floor(performance.now() / 16) * 16;
  const ratio = await jitRatio(crypto.subtle, coarse);
  expect(ratio).not.toBeNull();
  expect(ratio!).toBeLessThan(JIT_OFF_RATIO);
});

test(
  "JavaScriptCore without its JIT is detected as off",
  async () => {
    const child = Bun.spawn(
      [
        process.execPath,
        "-e",
        `import { jitLooksOff } from ${JSON.stringify(`${import.meta.dir}/jit.ts`)};
        console.debug = () => {};
        console.log(await jitLooksOff());`,
      ],
      {
        env: { ...process.env, BUN_JSC_useJIT: "0" },
        stdout: "pipe",
      },
    );
    expect((await new Response(child.stdout).text()).trim()).toBe("true");
    expect(await child.exited).toBe(0);
  },
  { retry: 2, timeout: 20000 },
);
