/**
 * This oracle owns Keyring's secret reveal lifecycle in `static/app.js`
 * (`reveal` and `say`), checked across the DOM fields, live-region
 * announcements, clipboard contents, link/form exits, and generator opener
 * handoff after every action and once pending work settles.
 *
 * ```js
 * reveal(panel)                                    // → countdown uses clearAfter (>0, else 30 s); Copy shown iff clipboard.writeText exists
 * copy.click()                                     // → writes field, resets deadline; clears clipboard on hide iff it still holds our value
 * clock.skip(clearAfter * 1000); visibilitychange  // → wipes & hides fields; never announces "Hiding in 0 seconds"
 * copy.click(); hide() (while write pending)       // → clears clipboard once write settles; never announces "clear in 30 seconds"
 * hideLink.click({ ctrlKey: true })                // → leaves current tab alone (not prevented, not wiped)
 * useButton.click() (after copy, readText stalls)  // → fills opener target, hides panel, closes window within 1.5 s
 * ```
 *
 * Why can a secret stay on the clipboard forever even after Keyring hides the
 * page? `navigator.clipboard.writeText` is asynchronous. If the user clicks
 * Copy and the countdown expires, or they click Hide or Back before the write
 * settles, checking only a synchronous `copied` flag skips the clear—and when
 * the write resolves a moment later, the timer is already gone.
 *
 * Four small parts drive the whole lifecycle: the reveal panel (visibility,
 * effective delay, deadline, and whether `Show for longer` exists), clipboard
 * ownership (`idle`, `pending`, `owned`, or `needs_retry`, plus the last value
 * Keyring actually wrote), a shared 1.5 s exit deadline for link navigation,
 * external form submission, and generator window close, and the live-region
 * announcements (`status` and `announce`).
 *
 * For every reveal panel (plain, typed, copy-only, or generator) and every
 * sequence of ticks, background skips, extensions, copies, and hides, the
 * countdown uses `data-clear-after` when it is a positive integer and 30 s
 * otherwise; once hidden, every `[data-secret-value]` field is wiped (`value`,
 * `textContent`, `defaultValue` all `""`) and hidden alongside action controls,
 * moving focus to `data-hide-link` when focus was inside the panel, and never
 * announcing `"Hiding in 0 seconds"` or `"Show for longer"` when `[data-extend]`
 * is absent (README.md Secrets; docs/architecture.md:10,474; Decision by Justin
 * Middler (GitHub jusso-dev), 2026-12-05).
 *
 * For every sequence of Copy clicks (including async/in-flight and failed
 * writes), external clipboard changes, hides, timeouts, and return/gesture
 * retries (`focus`, `visibilitychange`, `pointerdown`, `keydown`), Copy stays
 * hidden without `clipboard.writeText`; a failed Copy keeps tracking the
 * previously copied value; once hidden, Keyring clears the clipboard with `""`
 * iff it still holds our copied value (or `readText` is absent/refused),
 * retrying refused clears on return/gesture events; and an in-flight Copy
 * settling after hide never strands a secret or claims a future clear
 * (docs/architecture.md:10; commit 6825348; Decision by Justin Middler (GitHub
 * jusso-dev), 2026-12-05).
 *
 * For every link click and external form submit, modified/new-tab clicks,
 * `target`/`download`/`#` links, and non-Hide links/forms with nothing copied
 * are never prevented; unmodified Hide with nothing copied hides without
 * preventing navigation; and unmodified links (including Hide) or external
 * forms while a copy (settled or in flight) needs clearing prevent default,
 * hide, clear, and navigate/submit once when cleared (even if `writeText("")`
 * was refused) or after 1.5 s if stalled (commit f05e48d; Decision by Justin
 * Middler (GitHub jusso-dev), 2026-12-05).
 *
 * For every generator panel with `[data-use-value]`, the button is shown iff
 * `window.opener` is same-origin; a missing or closed target leaves the secret
 * visible and window open; a present target receives the value, hides with
 * `"Added to the secret form."`, clears any copied value, and closes the window
 * once cleared or after at most 1.5 s if stalled (tests/js/app.test.mjs;
 * Decision by Justin Middler (GitHub jusso-dev), 2026-12-05).
 *
 * For every valid panel and legal event sequence, `reveal` neither throws
 * synchronously nor produces unhandled promise rejections (docs/architecture.md:30).
 *
 * The oracle drives real `static/app.js` through Vite against a virtual DOM,
 * virtual clock, and deferred clipboard, recording plain-data snapshots at
 * `init`, each step, `final`, and `errors`, and compares them against the pure
 * reference model in `reveal-harness.ts`. Limits: runs on Node stubs rather
 * than a live browser engine, and covers `reveal` and `say` only (not
 * `liveFilter`, `copyPlain`, `idleNotice`, table wrappers, or counters).
 */

import { differs, oracleProperty, pass, violation } from '@tanstack/oracles'
import type { Observation, Verdict } from '@tanstack/oracles'
import {
  modelReveal,
  runRevealDriver,
  revealHistoryArb,
  type ErrorObservation,
  type RevealHistory,
  type RevealModelOutput,
  type StepExpectation,
  type StepObservation,
} from './reveal-harness.ts'

const ALL_STATES = [
  'invalid-clear-after-fallback',
  'zero-clear-after-fallback',
  'copy-only-panel',
  'typed-panel',
  'no-clipboard',
  'no-read-clipboard',
  'refuse-read-clipboard',
  'cross-origin-throws',
  'missing-status-region',
  'focus-recovered',
  'background-skip-hide',
  'copied',
  'failed-copy',
  'pending-copy',
  'pending-copy-raced-hide',
  'pending-copy-raced-nav',
  'failed-pending-clears-earlier',
  'dedup-concurrent-clear',
  'external-overwrite',
  'refused-clear',
  'retry-cleared',
  'clipboard-cleared',
  'extended',
  'modified-hide-click',
  'uncopied-hide-click',
  'stalled-nav-timeout',
  'form-submit-cleared',
  'use-value-filled',
  'use-value-opener-gone',
  'use-value-stalled-close',
] as const

function filterReached(
  expected: RevealModelOutput,
  allowed: ReadonlySet<string>,
): Array<string> {
  return expected.reachedStates.filter((s) => allowed.has(s))
}

function getStepPairs(
  observations: ReadonlyArray<Observation>,
  expected: RevealModelOutput,
): Array<{ checkpoint: string; obs: StepObservation; exp: StepExpectation }> {
  const pairs: Array<{
    checkpoint: string
    obs: StepObservation
    exp: StepExpectation
  }> = []
  for (const o of observations) {
    if (o.checkpoint === 'init') {
      pairs.push({
        checkpoint: 'init',
        obs: o.value as StepObservation,
        exp: expected.steps[0]!,
      })
    } else if (o.checkpoint.startsWith('step:')) {
      const idx = Number(o.checkpoint.slice(5))
      const exp = expected.steps[idx]
      if (exp) {
        pairs.push({
          checkpoint: o.checkpoint,
          obs: o.value as StepObservation,
          exp,
        })
      }
    } else if (o.checkpoint === 'final') {
      pairs.push({
        checkpoint: 'final',
        obs: o.value as StepObservation,
        exp: expected.finalExpectation,
      })
    }
  }
  return pairs
}

function corruptTrace(
  trace: ReadonlyArray<Observation>,
  checkpoint: string,
  mutate: (obs: StepObservation) => StepObservation,
): ReadonlyArray<Observation> | undefined {
  let changed = false
  const out = trace.map((o) => {
    if (o.checkpoint === checkpoint) {
      changed = true
      return { checkpoint: o.checkpoint, value: mutate({ ...(o.value as StepObservation) }) }
    }
    return o
  })
  return changed ? out : undefined
}

// ===========================================================================
// Law 1: Countdown, auto-hide, DOM scrubbing, and truthful warnings
// ===========================================================================

const L1_STATES = [
  'invalid-clear-after-fallback',
  'zero-clear-after-fallback',
  'copy-only-panel',
  'background-skip-hide',
  'focus-recovered',
  'extended',
] as const
const L1_MEASURED = ALL_STATES.filter(
  (s) => !(L1_STATES as ReadonlyArray<string>).includes(s),
)
const L1_ALLOWED = new Set<string>(ALL_STATES)

oracleProperty<RevealHistory, RevealModelOutput>({
  id: 'reveal.countdown-and-hide',
  owns: ['static/app.js#reveal', 'static/app.js#say'],
  law: {
    statement:
      'For every reveal panel (plain, typed, copy-only, or generator) and every sequence of ticks, background skips, extensions, copies, and hides, the countdown uses data-clear-after when it is a positive integer and 30 s otherwise; once hidden, every [data-secret-value] field is wiped and hidden alongside action controls, focus inside the panel moves to data-hide-link, and the panel never announces "Hiding in 0 seconds" or "Show for longer" when [data-extend] is absent.',
    authority:
      'README.md (Secrets); docs/architecture.md:10,474; tests/js/app.test.mjs:201-267,310-315; Decision by Justin Middler (GitHub jusso-dev), 2026-12-05 (fallback to 30 s for non-positive/non-numeric data-clear-after; no 0 s warning after hiding; omit "Show for longer" when [data-extend] is absent).',
    limits:
      'Runs against Node virtual DOM and clock stubs; covers reveal() and say() only.',
  },
  histories: {
    arbitrary: revealHistoryArb,
    runs: 30,
    fixedSeeds: [42],
    bases: 3,
    states: [...L1_STATES],
    measured: [...L1_MEASURED],
    constructed: [
      {
        name: 'negative clear-after falls back to 30s',
        enters: ['invalid-clear-after-fallback'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'plain',
          clearAfterAttr: '-5',
          clipboardMode: 'full',
          actions: [{ kind: 'tick', seconds: 5 }],
        }),
      },
      {
        name: 'zero clear-after falls back to 30s',
        enters: ['zero-clear-after-fallback'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'plain',
          clearAfterAttr: '0',
          clipboardMode: 'full',
          actions: [{ kind: 'tick', seconds: 5 }],
        }),
      },
      {
        name: 'copy-only panel warns without Show for longer',
        enters: ['copy-only-panel'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'copy_only',
          clearAfterAttr: '30',
          clipboardMode: 'full',
          actions: [{ kind: 'tick', seconds: 10 }, { kind: 'tick', seconds: 25 }],
        }),
      },
      {
        name: 'background skip past deadline hides without 0s warning',
        enters: ['background-skip-hide'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'plain',
          clearAfterAttr: '30',
          clipboardMode: 'full',
          actions: [
            { kind: 'skip', seconds: 40, returnVia: 'visibility_visible' },
          ],
        }),
      },
      {
        name: 'hide recovers keyboard focus from inside panel to hide link',
        enters: ['focus-recovered'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'plain',
          clearAfterAttr: '5',
          clipboardMode: 'full',
          initialFocus: 'copy',
          actions: [{ kind: 'tick', seconds: 6 }],
        }),
      },
      {
        name: 'extend resets deadline and keeps panel visible',
        enters: ['extended'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'plain',
          clearAfterAttr: '15',
          clipboardMode: 'full',
          actions: [
            { kind: 'tick', seconds: 10 },
            { kind: 'extend' },
            { kind: 'tick', seconds: 10 },
          ],
        }),
      },
    ],
  },
  model: modelReveal,
  reached: (_plan, _trace, expected) => filterReached(expected, L1_ALLOWED),
  driver: runRevealDriver,
  check: (_plan, observations, expected): Verdict => {
    const pairs = getStepPairs(observations, expected)
    for (const { checkpoint, obs, exp } of pairs) {
      if (checkpoint === 'init') {
        const expectedInitAnnounce = `Shown for ${exp.effectiveDelay} seconds, then hidden.${exp.forbidShowForLongerWarn ? '' : ' Choose Show for longer to keep it.'}`
        const d1 = differs(
          'init',
          'countdown-and-hide',
          obs.secsText,
          String(exp.effectiveDelay),
          'initial countdown seconds must match positive clearAfter or fallback to 30',
        )
        if (d1) return d1
        const d2 = differs(
          'init',
          'countdown-and-hide',
          obs.announceText,
          expectedInitAnnounce,
          'initial reveal announcement must state effective delay and only mention Show for longer when present',
        )
        if (d2) return d2
        const d3 = differs(
          'init',
          'countdown-and-hide',
          obs.countdownHidden,
          false,
          'countdown must be visible on reveal',
        )
        if (d3) return d3
      }

      // Visibility and DOM scrubbing
      const expectedAllHidden = !exp.visible
      const dVis = differs(
        checkpoint,
        'countdown-and-hide',
        obs.fieldHidden.every((h) => h === expectedAllHidden),
        true,
        expectedAllHidden
          ? 'all secret fields must be hidden once hidden/expired'
          : 'secret fields must remain visible before deadline',
      )
      if (dVis) return dVis

      if (!exp.visible) {
        const dWipe = differs(
          checkpoint,
          'countdown-and-hide',
          {
            values: obs.fieldValues,
            defaults: obs.fieldDefaultValues,
            texts: obs.fieldTexts,
            copiesHidden: obs.copyHidden.every(Boolean),
            countdownHidden: obs.countdownHidden,
            extendHidden: obs.extendHidden === null || obs.extendHidden,
            useHidden: obs.useHidden === null || obs.useHidden,
          },
          {
            values: obs.fieldValues.map(() => ''),
            defaults: obs.fieldDefaultValues.map(() => ''),
            texts: obs.fieldTexts.map(() => ''),
            copiesHidden: true,
            countdownHidden: true,
            extendHidden: true,
            useHidden: true,
          },
          'hiding must wipe every field value/defaultValue/textContent and hide all reveal controls',
        )
        if (dWipe) return dWipe

        if (exp.expectFocusOnHideLink) {
          const dFocus = differs(
            checkpoint,
            'countdown-and-hide',
            obs.activeElementId,
            'hide-link',
            'hiding must move focus from inside the panel to data-hide-link',
          )
          if (dFocus) return dFocus
        }
      }

      // Announcement truthfulness
      const spokeZero = obs.announceHistory.some((t) =>
        t.includes('Hiding in 0 seconds'),
      )
      if (exp.forbidZeroSecWarn && spokeZero) {
        return violation(
          checkpoint,
          'panel must never announce "Hiding in 0 seconds" after expiring',
          'countdown-and-hide',
          { actual: obs.announceHistory, expected: 'no "Hiding in 0 seconds" warning' },
        )
      }

      if (exp.forbidShowForLongerWarn) {
        const mentionedExtend = obs.announceHistory.some((t) =>
          t.includes('Show for longer'),
        )
        if (mentionedExtend) {
          return violation(
            checkpoint,
            'copy-only panel without [data-extend] must never mention "Show for longer"',
            'countdown-and-hide',
            { actual: obs.announceHistory, expected: 'no "Show for longer" mention' },
          )
        }
      }
    }
    return pass
  },
  calibrations: [
    {
      name: 'rejects un-wiped secret value after hide',
      law: 'countdown-and-hide',
      history: { constructed: 'hide recovers keyboard focus from inside panel to hide link' },
      corrupt: (trace) =>
        corruptTrace(trace, 'final', (obs) => ({
          ...obs,
          fieldValues: obs.fieldValues.map(() => 'leaked-secret'),
        })),
    },
    {
      name: 'rejects 0-second warning announcement',
      law: 'countdown-and-hide',
      history: { constructed: 'background skip past deadline hides without 0s warning' },
      corrupt: (trace) =>
        corruptTrace(trace, 'final', (obs) => ({
          ...obs,
          announceHistory: [
            ...obs.announceHistory,
            'Hiding in 0 seconds. Choose Show for longer to keep it.',
          ],
        })),
    },
  ],
})

// ===========================================================================
// Law 2: Clipboard copy, selective clearing, pending writes, and retries
// ===========================================================================

const L2_STATES = [
  'no-clipboard',
  'no-read-clipboard',
  'refuse-read-clipboard',
  'copied',
  'failed-copy',
  'pending-copy-raced-hide',
  'failed-pending-clears-earlier',
  'dedup-concurrent-clear',
  'external-overwrite',
  'refused-clear',
  'retry-cleared',
  'typed-panel',
] as const
const L2_MEASURED = ALL_STATES.filter(
  (s) => !(L2_STATES as ReadonlyArray<string>).includes(s),
)
const L2_ALLOWED = new Set<string>(ALL_STATES)

oracleProperty<RevealHistory, RevealModelOutput>({
  id: 'reveal.clipboard-clear',
  owns: ['static/app.js#reveal', 'static/app.js#say'],
  law: {
    statement:
      'For every sequence of Copy clicks (including async/in-flight and failed writes), external clipboard changes, hides, timeouts, and return/gesture retries, Copy stays hidden without clipboard.writeText; failed Copy keeps tracking the earlier copied value; once hidden, Keyring clears the clipboard iff it still holds our copied value (or readText is absent/refused), retrying refused clears on focus/visibility/pointer/key events; and an in-flight Copy settling after hide never strands a secret or announces a future clear.',
    authority:
      'docs/architecture.md:10; static/app.js:82-83,109-111; tests/js/app.test.mjs:53-101,269-308,400-428; commit 6825348; Decision by Justin Middler (GitHub jusso-dev), 2026-12-05 (pending copy racing with hide/timeout/navigation must never strand a secret).',
    limits:
      'Runs against Node virtual DOM and deferred clipboard stubs; covers reveal() and say() only.',
  },
  histories: {
    arbitrary: revealHistoryArb,
    runs: 30,
    fixedSeeds: [42],
    bases: 3,
    states: [...L2_STATES],
    measured: [...L2_MEASURED],
    constructed: [
      {
        name: 'copy buttons stay hidden without clipboard API',
        enters: ['no-clipboard'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'plain',
          clearAfterAttr: '30',
          clipboardMode: 'no_clipboard',
          actions: [{ kind: 'tick', seconds: 1 }],
        }),
      },
      {
        name: 'pending copy settling after timeout clears clipboard and never claims future clear',
        enters: ['pending-copy-raced-hide'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'plain',
          clearAfterAttr: '5',
          clipboardMode: 'full',
          actions: [
            { kind: 'copy', fieldIndex: 0, outcome: 'ok_async' },
            { kind: 'tick', seconds: 6 },
            { kind: 'settle_write' },
          ],
        }),
      },
      {
        name: 'typed secret failed second copy still clears first copied field',
        enters: ['typed-panel', 'copied', 'failed-copy'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'typed',
          clearAfterAttr: '30',
          clipboardMode: 'full',
          secretA: 's3cret-alpha',
          secretB: 'p@ss-bravo-99',
          actions: [
            { kind: 'copy', fieldIndex: 0, outcome: 'ok_sync' },
            { kind: 'copy', fieldIndex: 1, outcome: 'fail_sync' },
            { kind: 'pagehide' },
          ],
        }),
      },
      {
        name: 'external clipboard overwrite is left untouched on hide',
        enters: ['copied', 'external-overwrite'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'plain',
          clearAfterAttr: '30',
          clipboardMode: 'full',
          actions: [
            { kind: 'copy', fieldIndex: 0, outcome: 'ok_sync' },
            { kind: 'external_copy', text: 'other-clipboard-text' },
            { kind: 'pagehide' },
          ],
        }),
      },
      {
        name: 'refused clear on timeout is retried on gesture until cleared',
        enters: ['refused-clear', 'retry-cleared'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'plain',
          clearAfterAttr: '5',
          clipboardMode: 'full',
          actions: [
            { kind: 'copy', fieldIndex: 0, outcome: 'ok_sync' },
            { kind: 'set_write_refusal', refuse: true },
            { kind: 'tick', seconds: 6 },
            { kind: 'set_write_refusal', refuse: false },
            { kind: 'gesture', event: 'pointerdown' },
          ],
        }),
      },
      {
        name: 'browser without readText still clears clipboard on hide',
        enters: ['no-read-clipboard'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'plain',
          clearAfterAttr: '30',
          clipboardMode: 'no_read',
          actions: [
            { kind: 'copy', fieldIndex: 0, outcome: 'ok_sync' },
            { kind: 'pagehide' },
          ],
        }),
      },
      {
        name: 'refused clipboard read still overwrites clipboard on hide',
        enters: ['refuse-read-clipboard'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'plain',
          clearAfterAttr: '30',
          clipboardMode: 'refuse_read',
          actions: [
            { kind: 'copy', fieldIndex: 0, outcome: 'ok_sync' },
            { kind: 'pagehide' },
          ],
        }),
      },
      {
        name: 'external overwrite drops ownership before later gesture with refused read',
        enters: ['external-overwrite'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'plain',
          clearAfterAttr: '30',
          clipboardMode: 'full',
          actions: [
            { kind: 'copy', fieldIndex: 0, outcome: 'ok_sync' },
            { kind: 'external_copy', text: 'other-clipboard-text' },
            { kind: 'pagehide' },
            { kind: 'set_read_mode', mode: 'refuse' },
            { kind: 'gesture', event: 'pointerdown' },
          ],
        }),
      },
      {
        name: 'concurrent clear reuses in-flight read without duplicate reads',
        enters: ['dedup-concurrent-clear'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'plain',
          clearAfterAttr: '30',
          clipboardMode: 'full',
          actions: [
            { kind: 'copy', fieldIndex: 0, outcome: 'ok_sync' },
            { kind: 'set_read_mode', mode: 'defer' },
            { kind: 'click_link', target: 'hide', modifier: 'none' },
            { kind: 'click_link', target: 'back', modifier: 'none' },
            { kind: 'settle_read' },
          ],
        }),
      },
      {
        name: 'typed secret failed async second copy still clears first copied field',
        enters: ['failed-pending-clears-earlier'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'typed',
          clearAfterAttr: '30',
          clipboardMode: 'full',
          secretA: 's3cret-alpha',
          secretB: 'p@ss-bravo-99',
          actions: [
            { kind: 'copy', fieldIndex: 0, outcome: 'ok_sync' },
            { kind: 'copy', fieldIndex: 1, outcome: 'fail_async' },
            { kind: 'click_link', target: 'back', modifier: 'none' },
            { kind: 'settle_write' },
          ],
        }),
      },
    ],
  },
  model: modelReveal,
  reached: (_plan, _trace, expected) => filterReached(expected, L2_ALLOWED),
  driver: runRevealDriver,
  check: (_plan, observations, expected): Verdict => {
    const pairs = getStepPairs(observations, expected)
    for (let idx = 0; idx < pairs.length; idx++) {
      const { checkpoint, obs, exp } = pairs[idx]!
      if (checkpoint === 'init') {
        const dCopyVis = differs(
          'init',
          'clipboard-clear',
          obs.copyHidden.every((h) => h === !exp.copyShown),
          true,
          'Copy buttons must be visible iff navigator.clipboard.writeText exists',
        )
        if (dCopyVis) return dCopyVis
      }

      const dReads = differs(
        checkpoint,
        'clipboard-clear',
        obs.clipboardReads,
        exp.expectedReadCount,
        'concurrent clear requests must reuse the in-flight clear without duplicate clipboard reads',
      )
      if (dReads) return dReads

      if (exp.clipboardExpectation === 'cleared') {
        const dClr = differs(
          checkpoint,
          'clipboard-clear',
          obs.clipboardText,
          '',
          'clipboard must be cleared once panel is hidden and copy has settled',
        )
        if (dClr) return dClr
      } else if (exp.clipboardExpectation === 'preserved') {
        const dPres = differs(
          checkpoint,
          'clipboard-clear',
          obs.clipboardText,
          exp.expectedExternalText,
          'clipboard must not overwrite text the user copied elsewhere',
        )
        if (dPres) return dPres
      }

      if (exp.forbidCopiedStatusWhileHidden) {
        if (obs.statusText.startsWith('Copied. Keyring will try to clear')) {
          return violation(
            checkpoint,
            'hidden panel must never claim "Copied. Keyring will try to clear..."',
            'clipboard-clear',
            { actual: obs.statusText, expected: 'hidden/cleared status, not a future clear promise' },
          )
        }
      }
      if (!exp.visible && idx > 0 && !pairs[idx - 1]!.exp.visible) {
        const prevLen = pairs[idx - 1]!.obs.statusHistory.length
        const added = obs.statusHistory.slice(prevLen)
        if (added.some((t) => t.startsWith('Copied. Keyring will try to clear'))) {
          return violation(
            checkpoint,
            'hidden panel must never announce a new "Copied. Keyring will try to clear..." status',
            'clipboard-clear',
            { actual: added, expected: 'no new Copied announcement while hidden' },
          )
        }
      }
    }
    return pass
  },
  calibrations: [
    {
      name: 'rejects secret left on clipboard after hide',
      law: 'clipboard-clear',
      history: {
        constructed:
          'typed secret failed second copy still clears first copied field',
      },
      corrupt: (trace) =>
        corruptTrace(trace, 'final', (obs) => ({
          ...obs,
          clipboardText: 's3cret-alpha',
        })),
    },
    {
      name: 'rejects wiping user external clipboard text',
      law: 'clipboard-clear',
      history: {
        constructed: 'external clipboard overwrite is left untouched on hide',
      },
      corrupt: (trace) =>
        corruptTrace(trace, 'final', (obs) => ({
          ...obs,
          clipboardText: '',
        })),
    },
  ],
})

// ===========================================================================
// Law 3: Navigation and external form-submission handoff
// ===========================================================================

const L3_STATES = [
  'modified-hide-click',
  'uncopied-hide-click',
  'pending-copy-raced-nav',
  'stalled-nav-timeout',
  'form-submit-cleared',
] as const
const L3_MEASURED = ALL_STATES.filter(
  (s) => !(L3_STATES as ReadonlyArray<string>).includes(s),
)
const L3_ALLOWED = new Set<string>(ALL_STATES)

oracleProperty<RevealHistory, RevealModelOutput>({
  id: 'reveal.navigation-handoff',
  owns: ['static/app.js#reveal', 'static/app.js#say'],
  law: {
    statement:
      'For every link click and external form submit, modified/new-tab clicks, target/download/# links, and non-Hide links/forms with nothing copied are never prevented; unmodified Hide with nothing copied hides without preventing navigation; and unmodified links (including Hide) or external forms while a copy (settled or in flight) needs clearing prevent default, hide, clear, and navigate/submit once when cleared (even if writeText("") was refused) or after 1.5 s if stalled.',
    authority:
      'commit f05e48d; static/app.js:238-282; tests/js/app.test.mjs:103-199; Decision by Justin Middler (GitHub jusso-dev), 2026-12-05 (modified clicks on Hide follow the same !newTab rule; leaving after a refused clear is intended).',
    limits:
      'Runs against Node virtual DOM and clock stubs; covers reveal() and say() only.',
  },
  histories: {
    arbitrary: revealHistoryArb,
    runs: 30,
    fixedSeeds: [42],
    bases: 3,
    states: [...L3_STATES],
    measured: [...L3_MEASURED],
    constructed: [
      {
        name: 'modified click on Hide link leaves current tab alone',
        enters: ['modified-hide-click'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'plain',
          clearAfterAttr: '30',
          clipboardMode: 'full',
          actions: [
            { kind: 'copy', fieldIndex: 0, outcome: 'ok_sync' },
            { kind: 'click_link', target: 'hide', modifier: 'ctrl' },
          ],
        }),
      },
      {
        name: 'navigation waits when a copy write is still pending',
        enters: ['pending-copy-raced-nav'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'plain',
          clearAfterAttr: '30',
          clipboardMode: 'full',
          actions: [
            { kind: 'copy', fieldIndex: 0, outcome: 'ok_async' },
            { kind: 'click_link', target: 'back', modifier: 'none' },
            { kind: 'settle_write' },
          ],
        }),
      },
      {
        name: 'stalled clipboard read still navigates after 1.5 s',
        enters: ['stalled-nav-timeout'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'plain',
          clearAfterAttr: '30',
          clipboardMode: 'full',
          actions: [
            { kind: 'copy', fieldIndex: 0, outcome: 'ok_sync' },
            { kind: 'set_read_mode', mode: 'stall' },
            { kind: 'click_link', target: 'nav', modifier: 'left' },
            { kind: 'tick', seconds: 2 },
          ],
        }),
      },
      {
        name: 'unmodified Hide with nothing copied hides immediately without preventing navigation',
        enters: ['uncopied-hide-click'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'plain',
          clearAfterAttr: '30',
          clipboardMode: 'full',
          actions: [{ kind: 'click_link', target: 'hide', modifier: 'none' }],
        }),
      },
      {
        name: 'external form submit clears clipboard before submitting',
        enters: ['form-submit-cleared'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'plain',
          clearAfterAttr: '30',
          clipboardMode: 'full',
          actions: [
            { kind: 'copy', fieldIndex: 0, outcome: 'ok_sync' },
            { kind: 'submit_form', target: 'external' },
          ],
        }),
      },
    ],
  },
  model: modelReveal,
  reached: (_plan, _trace, expected) => filterReached(expected, L3_ALLOWED),
  driver: runRevealDriver,
  check: (_plan, observations, expected): Verdict => {
    const pairs = getStepPairs(observations, expected)
    for (const { checkpoint, obs, exp } of pairs) {
      if (exp.expectedDefaultPrevented !== null) {
        const dPrev = differs(
          checkpoint,
          'navigation-handoff',
          obs.defaultPrevented,
          exp.expectedDefaultPrevented,
          'link/form defaultPrevented must match whether a copy needs clearing on a same-tab exit',
        )
        if (dPrev) return dPrev
      }
      const dAssign = differs(
        checkpoint,
        'navigation-handoff',
        obs.assigned.length,
        exp.minAssignedCount,
        'navigation count must match settled/timed-out same-tab exits',
      )
      if (dAssign) return dAssign

      if (exp.expectedAssignedHref !== null && exp.minAssignedCount > 0) {
        const dHref = differs(
          checkpoint,
          'navigation-handoff',
          obs.assigned[obs.assigned.length - 1],
          exp.expectedAssignedHref,
          'navigated URL must match the clicked link href',
        )
        if (dHref) return dHref
      }

      const dForm = differs(
        checkpoint,
        'navigation-handoff',
        obs.externalFormSubmits,
        exp.minExternalSubmits,
        'external form submit count must match settled/timed-out exits',
      )
      if (dForm) return dForm

      const dInternal = differs(
        checkpoint,
        'navigation-handoff',
        obs.internalFormSubmits,
        0,
        'forms inside the reveal panel must never be programmatically re-submitted',
      )
      if (dInternal) return dInternal

      if (!exp.visible) {
        const dHidden = differs(
          checkpoint,
          'navigation-handoff',
          obs.fieldHidden.every(Boolean),
          true,
          'exiting via Hide or a copy-protected link must hide all secret fields',
        )
        if (dHidden) return dHidden
      }
    }
    return pass
  },
  calibrations: [
    {
      name: 'rejects hijacked modified click on Hide link',
      law: 'navigation-handoff',
      history: {
        constructed: 'modified click on Hide link leaves current tab alone',
      },
      corrupt: (trace) =>
        corruptTrace(trace, 'step:2', (obs) => ({
          ...obs,
          defaultPrevented: true,
          assigned: ['/secrets/db'],
        })),
    },
    {
      name: 'rejects missing external form submission after clear',
      law: 'navigation-handoff',
      history: {
        constructed: 'external form submit clears clipboard before submitting',
      },
      corrupt: (trace) =>
        corruptTrace(trace, 'final', (obs) => ({
          ...obs,
          externalFormSubmits: 0,
        })),
    },
  ],
})

// ===========================================================================
// Law 4: "Use this value" handoff to a same-origin opener
// ===========================================================================

const L4_STATES = [
  'cross-origin-throws',
  'use-value-filled',
  'use-value-opener-gone',
  'use-value-stalled-close',
] as const
const L4_MEASURED = ALL_STATES.filter(
  (s) => !(L4_STATES as ReadonlyArray<string>).includes(s),
)
const L4_ALLOWED = new Set<string>(ALL_STATES)

oracleProperty<RevealHistory, RevealModelOutput>({
  id: 'reveal.use-this-value',
  owns: ['static/app.js#reveal', 'static/app.js#say'],
  law: {
    statement:
      'For every generator panel with [data-use-value], the button is shown iff window.opener is same-origin; clicking when the opener is closed or lacks the target input leaves the secret visible and window open; clicking when the target exists writes the value, hides with "Added to the secret form.", clears any copied value, and closes the window once cleared or after at most 1.5 s if stalled.',
    authority:
      'static/app.js:211-237; tests/js/app.test.mjs:348-374,437-456; Decision by Justin Middler (GitHub jusso-dev), 2026-12-05 (cap clipboard-clear wait at 1.5 s before window.close()).',
    limits:
      'Runs against Node virtual DOM and opener stubs; covers reveal() and say() only.',
  },
  histories: {
    arbitrary: revealHistoryArb,
    runs: 30,
    fixedSeeds: [42],
    bases: 3,
    states: [...L4_STATES],
    measured: [...L4_MEASURED],
    constructed: [
      {
        name: 'use this value fills same-origin target and closes window',
        enters: ['use-value-filled'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'generator',
          clearAfterAttr: '30',
          clipboardMode: 'full',
          openerMode: 'same_origin_present',
          useTarget: 'passphrase',
          actions: [{ kind: 'use_value' }],
        }),
      },
      {
        name: 'use this value explains when opener form is gone',
        enters: ['use-value-opener-gone'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'generator',
          clearAfterAttr: '30',
          clipboardMode: 'full',
          openerMode: 'same_origin_missing',
          useTarget: 'value',
          hasStatusRegion: true,
          actions: [{ kind: 'use_value' }],
        }),
      },
      {
        name: 'throwing cross-origin opener keeps Use this value hidden',
        enters: ['cross-origin-throws'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'generator',
          clearAfterAttr: '30',
          clipboardMode: 'full',
          openerMode: 'cross_origin_throws',
          useTarget: 'value',
          actions: [{ kind: 'tick', seconds: 1 }],
        }),
      },
      {
        name: 'use this value closes within 1.5 s when clipboard read stalls',
        enters: ['use-value-stalled-close'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'generator',
          clearAfterAttr: '30',
          clipboardMode: 'full',
          openerMode: 'same_origin_present',
          useTarget: 'value',
          actions: [
            { kind: 'copy', fieldIndex: 0, outcome: 'ok_sync' },
            { kind: 'set_read_mode', mode: 'stall' },
            { kind: 'use_value' },
            { kind: 'tick', seconds: 2 },
          ],
        }),
      },
    ],
  },
  model: modelReveal,
  reached: (_plan, _trace, expected) => filterReached(expected, L4_ALLOWED),
  driver: runRevealDriver,
  check: (_plan, observations, expected): Verdict => {
    const pairs = getStepPairs(observations, expected)
    for (const { checkpoint, obs, exp } of pairs) {
      if (checkpoint === 'init' && obs.useHidden !== null) {
        const dUse = differs(
          'init',
          'use-this-value',
          obs.useHidden,
          !exp.useShown,
          '"Use this value" must be shown iff window.opener is same-origin',
        )
        if (dUse) return dUse
      }
      if (exp.expectedOpenerValue !== null) {
        const dVal = differs(
          checkpoint,
          'use-this-value',
          obs.openerTargetValue,
          exp.expectedOpenerValue,
          'same-origin opener target value must match Use this value handoff',
        )
        if (dVal) return dVal
      }
      if (exp.expectedWindowClosed !== null) {
        const dClose = differs(
          checkpoint,
          'use-this-value',
          obs.windowClosed,
          exp.expectedWindowClosed,
          'generator window must close once clear settles or after 1.5 s timeout',
        )
        if (dClose) return dClose
      }
      if (exp.expectedUseGoneStatus) {
        const dGone = differs(
          checkpoint,
          'use-this-value',
          obs.statusText,
          "The secret form isn't open any more. Copy the value instead.",
          'Use this value must explain when the opener secret form is no longer available',
        )
        if (dGone) return dGone
        const dStillVis = differs(
          checkpoint,
          'use-this-value',
          obs.fieldHidden.every((h) => !h),
          true,
          'Use this value must leave the secret visible when the opener form is gone',
        )
        if (dStillVis) return dStillVis
      }
    }
    return pass
  },
  calibrations: [
    {
      name: 'rejects unclosed generator window after Use this value',
      law: 'use-this-value',
      history: {
        constructed:
          'use this value closes within 1.5 s when clipboard read stalls',
      },
      corrupt: (trace) =>
        corruptTrace(trace, 'final', (obs) => ({
          ...obs,
          windowClosed: false,
        })),
    },
  ],
})

// ===========================================================================
// Law 5: No throw and no unhandled rejection on valid input
// ===========================================================================

const L5_STATES = ['copied', 'refused-clear', 'missing-status-region'] as const
const L5_MEASURED = ALL_STATES.filter(
  (s) => !(L5_STATES as ReadonlyArray<string>).includes(s),
)
const L5_ALLOWED = new Set<string>(ALL_STATES)

oracleProperty<RevealHistory, RevealModelOutput>({
  id: 'reveal.no-throw',
  owns: ['static/app.js#reveal', 'static/app.js#say'],
  law: {
    statement:
      'For every valid reveal panel and legal sequence of user, timer, clipboard, focus/visibility, link, and form events, reveal neither throws synchronously nor produces unhandled promise rejections.',
    authority:
      'docs/architecture.md:30 ("Pages work without it"); tests/js/app.test.mjs.',
    limits:
      'Runs against Node virtual DOM and clock stubs; covers reveal() and say() only.',
  },
  histories: {
    arbitrary: revealHistoryArb,
    runs: 30,
    fixedSeeds: [42],
    bases: 3,
    states: [...L5_STATES],
    measured: [...L5_MEASURED],
    constructed: [
      {
        name: 'intermittent clipboard failures produce no throw or unhandled rejection',
        enters: ['copied', 'refused-clear'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'typed',
          clearAfterAttr: '5',
          clipboardMode: 'refuse_read',
          actions: [
            { kind: 'copy', fieldIndex: 0, outcome: 'ok_sync' },
            { kind: 'set_write_refusal', refuse: true },
            { kind: 'tick', seconds: 6 },
            { kind: 'gesture', event: 'focus' },
            { kind: 'pagehide' },
          ],
        }),
      },
      {
        name: 'missing status region never throws when copying or hiding',
        enters: ['missing-status-region'],
        build: (g): RevealHistory => ({
          ...g,
          mode: 'plain',
          clearAfterAttr: '5',
          clipboardMode: 'full',
          hasStatusRegion: false,
          actions: [
            { kind: 'copy', fieldIndex: 0, outcome: 'ok_sync' },
            { kind: 'pagehide' },
          ],
        }),
      },
    ],
  },
  model: modelReveal,
  reached: (_plan, _trace, expected) => filterReached(expected, L5_ALLOWED),
  driver: runRevealDriver,
  check: (_plan, observations): Verdict => {
    const errEntry = observations.find((o) => o.checkpoint === 'errors')
    if (!errEntry) return pass
    const err = errEntry.value as ErrorObservation
    const dSync = differs(
      'errors',
      'no-throw',
      err.syncError,
      null,
      'reveal must not throw synchronously on legal input',
    )
    if (dSync) return dSync
    return (
      differs(
        'errors',
        'no-throw',
        err.unhandledRejections,
        [],
        'reveal must not leave unhandled promise rejections',
      ) ?? pass
    )
  },
  calibrations: [
    {
      name: 'rejects unhandled promise rejection',
      law: 'no-throw',
      history: {
        constructed:
          'intermittent clipboard failures produce no throw or unhandled rejection',
      },
      corrupt: (trace) => {
        let hit = false
        const out = trace.map((o) => {
          if (o.checkpoint === 'errors') {
            hit = true
            return {
              checkpoint: 'errors',
              value: { syncError: null, unhandledRejections: ['boom'] },
            }
          }
          return o
        })
        return hit ? out : undefined
      },
    },
  ],
})
