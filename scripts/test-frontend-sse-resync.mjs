import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const JS_DIR = path.join(REPO_ROOT, "src", "frontend", "js");

async function loadApiModule() {
  const apiSrc = fs.readFileSync(path.join(JS_DIR, "api.js"), "utf8");
  return import(`data:text/javascript;base64,${Buffer.from(apiSrc, "utf8").toString("base64")}`);
}

const apiMod = await loadApiModule();

test("defect #1: stale running snapshot never revives completed turn or drops finalized message", () => {
  const snapshotStartedAt = 2000;
  // turn_done arrived via SSE at t=2010 while resync fetch was in flight
  const completedStream = {
    active: false,
    optimistic: false,
    runId: 7,
    lastCompletedRunId: 7,
    completedAt: 2010,
    step: 0,
    startedAt: 0,
    thinking: "",
    thinkingOpen: false,
    thinkingDone: true,
    thinkingElapsedMs: 0,
    text: "",
    tools: [],
  };

  // Stale snapshot still reports run_id=7 running
  const staleLive = {
    running: true,
    run_id: 7,
    step: 2,
    started_at: 1,
    thinking_buffer: "old thinking",
    text_buffer: "partial text",
  };
  const reconciled = apiMod.reconcileThreadStreamFromSnapshot(completedStream, staleLive, {
    fetchedOk: true,
    snapshotStartedAt,
  });
  assert.equal(reconciled, completedStream);
  assert.equal(reconciled.active, false);

  // Even when runId was 0 on turn_done (lagged before run_id known), completedAt >= snapshotStartedAt guards revival
  const completedNoRunId = {
    ...completedStream,
    runId: 0,
    lastCompletedRunId: 0,
    completedAt: 2010,
  };
  const reconciledNoId = apiMod.reconcileThreadStreamFromSnapshot(completedNoRunId, staleLive, {
    fetchedOk: true,
    snapshotStartedAt,
  });
  assert.equal(reconciledNoId, completedNoRunId);
  assert.equal(reconciledNoId.active, false);

  // Finalized assistant message added at t=2010 is preserved when stale snapshot omits it
  const prevMsgs = [
    { id: "u-1", role: "user", content: "hello" },
    { id: "asst-2010", role: "assistant", content: "final answer", _clientAddedAt: 2010 },
  ];
  const staleMsgs = [{ id: "u-1", role: "user", content: "hello" }];
  const mergedStale = apiMod.mergeThreadMessagesFromSnapshot(prevMsgs, staleMsgs, {
    snapshotStartedAt,
  });
  assert.equal(mergedStale.length, 2);
  assert.equal(mergedStale[1].content, "final answer");

  // When fresh snapshot already contains the persisted assistant message, do not duplicate it
  const freshMsgs = [
    { id: "u-1", role: "user", content: "hello" },
    { id: "db-asst-99", role: "assistant", content: "final answer" },
  ];
  const mergedFresh = apiMod.mergeThreadMessagesFromSnapshot(prevMsgs, freshMsgs, {
    snapshotStartedAt,
  });
  assert.equal(mergedFresh.length, 2);
  assert.equal(mergedFresh[1].id, "db-asst-99");
});

test("defect #2: stale snapshot never regresses newer runId or wipes optimistic turn/messages", () => {
  const snapshotStartedAt = 2000;

  // Case A: Newer runId=8 active while stale snapshot reports run_id=7 running or stopped
  const newerRunStream = {
    active: true,
    optimistic: false,
    runId: 8,
    lastCompletedRunId: 7,
    step: 1,
    startedAt: 2015,
    thinking: "new thought",
    text: "new text",
    tools: [],
  };
  const afterStaleRunning = apiMod.reconcileThreadStreamFromSnapshot(
    newerRunStream,
    { running: true, run_id: 7, step: 3, text_buffer: "old run 7 text" },
    { fetchedOk: true, snapshotStartedAt },
  );
  assert.equal(afterStaleRunning, newerRunStream);
  assert.equal(afterStaleRunning.runId, 8);
  assert.equal(afterStaleRunning.text, "new text");

  const afterStaleNull = apiMod.reconcileThreadStreamFromSnapshot(newerRunStream, null, {
    fetchedOk: true,
    snapshotStartedAt,
  });
  assert.equal(afterStaleNull, newerRunStream);
  assert.equal(afterStaleNull.active, true);

  // Case B: Optimistic turn before sendChat returns (runId=0, startedAt >= snapshotStartedAt)
  const optimisticStream = {
    active: true,
    optimistic: true,
    runId: 0,
    lastCompletedRunId: 0,
    step: 1,
    startedAt: 2010,
    thinking: "",
    text: "",
    tools: [],
  };
  const keptOptimisticNull = apiMod.reconcileThreadStreamFromSnapshot(optimisticStream, null, {
    fetchedOk: true,
    snapshotStartedAt,
  });
  assert.equal(keptOptimisticNull, optimisticStream);
  assert.equal(keptOptimisticNull.active, true);

  // Optimistic local-u-* and local-steer-* messages survive stale snapshot
  const prevMsgs = [
    { id: "u-1", role: "user", content: "first" },
    { id: "a-1", role: "assistant", content: "reply 1" },
    { id: "local-u-2010", role: "user", content: "second prompt", _clientAddedAt: 2010 },
    { id: "local-steer-2015", role: "user", content: "steer note", is_steer: true, _clientAddedAt: 2015 },
  ];
  const staleSnapshot = [
    { id: "u-1", role: "user", content: "first" },
    { id: "a-1", role: "assistant", content: "reply 1" },
  ];
  const merged = apiMod.mergeThreadMessagesFromSnapshot(prevMsgs, staleSnapshot, {
    snapshotStartedAt,
  });
  assert.equal(merged.length, 4);
  assert.equal(merged[2].id, "local-u-2010");
  assert.equal(merged[3].id, "local-steer-2015");

  // Once backend persists second prompt, local-u-* is deduplicated cleanly
  const persistedSnapshot = [
    ...staleSnapshot,
    { id: "db-u-2", role: "user", content: "second prompt" },
  ];
  const deduped = apiMod.mergeThreadMessagesFromSnapshot(prevMsgs, persistedSnapshot, {
    snapshotStartedAt,
  });
  assert.equal(deduped.length, 4);
  assert.equal(deduped[2].id, "db-u-2");
  assert.equal(deduped[3].id, "local-steer-2015");
});

test("defect #3: monotonic (runId, step) buffer merge preserves >256KB SSE text, blocks step regression, advances cleanly", () => {
  const longSseText = "A".repeat(270_000);
  const longSseThinking = "T".repeat(260_000);
  const cappedServerText = "A".repeat(256 * 1024);
  const cappedServerThinking = "T".repeat(120_000);

  const activeStep2 = {
    active: true,
    optimistic: false,
    runId: 12,
    lastCompletedRunId: 11,
    step: 2,
    startedAt: 1000,
    thinking: longSseThinking,
    thinkingOpen: false,
    thinkingDone: true,
    thinkingElapsedMs: 500,
    text: longSseText,
    tools: [{ id: "tc-1", name: "fs_read_file", status: "done" }],
  };

  // Same (runId=12, step=2) with shorter backend snapshot -> never truncate client SSE buffer
  const mergedSameStep = apiMod.reconcileThreadStreamFromSnapshot(
    activeStep2,
    {
      running: true,
      run_id: 12,
      step: 2,
      thinking_buffer: cappedServerThinking,
      text_buffer: cappedServerText,
    },
    { fetchedOk: true, snapshotStartedAt: 2000 },
  );
  assert.equal(mergedSameStep.step, 2);
  assert.equal(mergedSameStep.text.length, 270_000);
  assert.equal(mergedSameStep.thinking.length, 260_000);
  assert.equal(mergedSameStep.tools.length, 1);

  // Stale earlier step (step=1 < prev.step=2) -> ignored completely
  const afterStepRegression = apiMod.reconcileThreadStreamFromSnapshot(
    activeStep2,
    {
      running: true,
      run_id: 12,
      step: 1,
      thinking_buffer: "step 1 old thought",
      text_buffer: "step 1 old text",
    },
    { fetchedOk: true, snapshotStartedAt: 2000 },
  );
  assert.equal(afterStepRegression, activeStep2);
  assert.equal(afterStepRegression.step, 2);
  assert.equal(afterStepRegression.text.length, 270_000);

  // Newer step (step=3 > prev.step=2) -> advances cleanly with new step buffers (no step 2 contamination)
  const afterStepAdvance = apiMod.reconcileThreadStreamFromSnapshot(
    activeStep2,
    {
      running: true,
      run_id: 12,
      step: 3,
      thinking_buffer: "step 3 thought",
      text_buffer: "step 3 text",
    },
    { fetchedOk: true, snapshotStartedAt: 2000 },
  );
  assert.equal(afterStepAdvance.step, 3);
  assert.equal(afterStepAdvance.thinking, "step 3 thought");
  assert.equal(afterStepAdvance.text, "step 3 text");
  assert.equal(afterStepAdvance.tools.length, 1);
});

test("dropped turn_done recovery still clears stale active stream when backend reports idle", () => {
  const stuckStream = {
    active: true,
    optimistic: false,
    runId: 7,
    lastCompletedRunId: 6,
    step: 2,
    startedAt: 1000,
    thinking: "thinking...",
    text: "partial",
    tools: [{ id: "tc-1", name: "fs_read_file", status: "running" }],
  };
  const cleared = apiMod.reconcileThreadStreamFromSnapshot(stuckStream, null, {
    fetchedOk: true,
    snapshotStartedAt: 2000,
  });
  assert.equal(cleared.active, false);
  assert.equal(cleared.runId, 7);
  assert.equal(cleared.lastCompletedRunId, 7);
  assert.equal(cleared.text, "");
  assert.equal(cleared.thinking, "");
  assert.deepEqual(cleared.tools, []);
});

test("createResyncCoalescer enforces single-flight and coalesces bursts into one trailing rerun", async () => {
  const calls = [];
  const resolvers = [];
  const coalescer = apiMod.createResyncCoalescer(
    (ev) =>
      new Promise((resolve) => {
        calls.push(ev);
        resolvers.push(resolve);
      }),
    { minIntervalMs: 30 },
  );

  coalescer.trigger({ type: "resync_required", skipped: 4 });
  coalescer.trigger({ type: "resync_required", skipped: 9 });
  coalescer.trigger({ type: "resync_required", skipped: 19 });
  assert.equal(calls.length, 1);

  resolvers[0]();
  await new Promise((r) => setTimeout(r, 70));
  assert.equal(calls.length, 2);
  assert.equal(calls[1].skipped, 19);

  resolvers[1]();
  coalescer.dispose();
});

test("connectSse routes resync_required to onResync without closing EventSource", () => {
  let lastEs = null;
  class MockEventSource {
    constructor(url) {
      this.url = url;
      this.closed = false;
      lastEs = this;
    }
    close() {
      this.closed = true;
    }
  }
  const origES = globalThis.EventSource;
  globalThis.EventSource = MockEventSource;
  try {
    const events = [];
    const resyncs = [];
    const stop = apiMod.connectSse({
      onEvent: (ev) => events.push(ev),
      onResync: (ev) => resyncs.push(ev),
      onStatus: () => {},
    });
    assert.ok(lastEs);
    lastEs.onmessage({
      data: JSON.stringify({ type: "resync_required", reason: "sse_lagged", skipped: 12 }),
    });
    assert.equal(resyncs.length, 1);
    assert.equal(resyncs[0].skipped, 12);
    assert.equal(events.length, 0);
    assert.equal(lastEs.closed, false);

    lastEs.onmessage({
      data: JSON.stringify({ type: "turn_done", thread_id: "t1", content: "done" }),
    });
    assert.equal(events.length, 1);
    assert.equal(events[0].type, "turn_done");
    stop();
  } finally {
    globalThis.EventSource = origES;
  }
});

test("app.js wires Promise.allSettled non-destructive aux preservation, monotonic message merge, and 0 emojis", () => {
  const appSrc = fs.readFileSync(path.join(JS_DIR, "app.js"), "utf8");
  const apiSrc = fs.readFileSync(path.join(JS_DIR, "api.js"), "utf8");
  const emojiRe = /[\p{Extended_Pictographic}]/u;
  assert.equal(emojiRe.test(apiSrc), false, "api.js must contain 0 Unicode emojis");
  assert.equal(emojiRe.test(appSrc), false, "app.js must contain 0 Unicode emojis");
  assert.ok(appSrc.includes("Promise.allSettled(["), "loadThreadMessages must use Promise.allSettled");
  assert.ok(
    appSrc.includes("mergeThreadMessagesFromSnapshot("),
    "loadThreadMessages must merge messages monotonically",
  );
  assert.ok(appSrc.includes("snapshotStartedAt"), "resync must thread snapshotStartedAt");
  assert.ok(appSrc.includes("lastCompletedRunId"), "app.js must track lastCompletedRunId");
});
