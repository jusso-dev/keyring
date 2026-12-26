import fc from 'fast-check'
import { vi } from 'vitest'

// ---------------------------------------------------------------------------
// History grammar (pure data, round-trippable by fast-check's shrinker)
// ---------------------------------------------------------------------------

export type PanelMode = 'plain' | 'typed' | 'copy_only' | 'generator'
export type ClearAfterAttr =
  | '30'
  | '25'
  | '20'
  | '15'
  | '5'
  | '0'
  | '-5'
  | ''
  | 'abc'
  | 'missing'
export type ClipboardMode = 'full' | 'no_read' | 'refuse_read' | 'no_clipboard'
/** How the system's clipboard keeps a line break. Windows keeps LF as CR LF. */
export type LineBreaks = 'lf' | 'crlf'
export type OpenerMode =
  | 'none'
  | 'cross_origin'
  | 'cross_origin_throws'
  | 'same_origin_present'
  | 'same_origin_missing'
  | 'same_origin_closed'
export type InitialFocus = 'none' | 'copy' | 'outside'
export type ReturnEvent =
  | 'visibility_visible'
  | 'visibility_hidden'
  | 'focus'
  | 'pointerdown'
  | 'keydown'
  | 'none'
export type CopyOutcome = 'ok_sync' | 'ok_async' | 'fail_sync' | 'fail_async'
export type LinkTarget = 'hide' | 'back' | 'nav' | 'new_tab' | 'download' | 'hash'
export type ClickModifier =
  | 'none'
  | 'left'
  | 'ctrl'
  | 'meta'
  | 'shift'
  | 'alt'
  | 'middle'
export type FormTarget = 'external' | 'internal'

export type RevealAction =
  | { kind: 'tick'; seconds: number }
  | { kind: 'advance_ms'; ms: number }
  | { kind: 'skip'; seconds: number; returnVia: ReturnEvent }
  | { kind: 'copy'; fieldIndex: 0 | 1; outcome: CopyOutcome; postWaitMs: 0 | 150 }
  | { kind: 'settle_write' }
  | { kind: 'settle_read' }
  | { kind: 'external_copy'; text: string }
  | { kind: 'set_write_refusal'; refuse: boolean }
  | { kind: 'set_read_mode'; mode: 'normal' | 'refuse' | 'stall' | 'defer' }
  | { kind: 'extend' }
  | {
      kind: 'click_link'
      target: LinkTarget
      modifier: ClickModifier
      postWaitMs: 0 | 150
    }
  | { kind: 'submit_form'; target: FormTarget }
  | { kind: 'use_value'; postWaitMs: 0 | 150 }
  | { kind: 'pagehide' }
  | { kind: 'gesture'; event: Exclude<ReturnEvent, 'none'> }

export interface RevealHistory {
  mode: PanelMode
  clearAfterAttr: ClearAfterAttr
  clipboardMode: ClipboardMode
  lineBreaks: LineBreaks
  openerMode: OpenerMode
  useTarget: '' | 'value' | 'passphrase'
  initialFocus: InitialFocus
  hasStatusRegion: boolean
  secretA: string
  secretB: string
  actions: Array<RevealAction>
}

/** What readText gives back after `text` was written, on such a system. */
function kept(text: string, lineBreaks: LineBreaks): string {
  return lineBreaks === 'crlf' ? text.split('\n').join('\r\n') : text
}

const secretValueArb = fc.constantFrom(
  's3cret-alpha',
  'p@ss-bravo-99',
  'token_charlie_!#',
  'ssh-delta-line',
  'key-echo-42',
  'pem-line-one\npem-line-two\n',
)

const externalCopyArb = fc.constantFrom(
  'other-clipboard-text',
  'user-copied-url',
  'notes-from-elsewhere',
)

export const revealActionArb: fc.Arbitrary<RevealAction> = fc.oneof(
  fc.record({
    kind: fc.constant('tick' as const),
    seconds: fc.integer({ min: 1, max: 40 }),
  }),
  fc.record({
    kind: fc.constant('advance_ms' as const),
    ms: fc.integer({ min: 1, max: 1600 }),
  }),
  fc.record({
    kind: fc.constant('skip' as const),
    seconds: fc.integer({ min: 1, max: 60 }),
    returnVia: fc.constantFrom<ReturnEvent>(
      'visibility_visible',
      'visibility_hidden',
      'focus',
      'pointerdown',
      'keydown',
      'none',
    ),
  }),
  fc.record({
    kind: fc.constant('copy' as const),
    fieldIndex: fc.constantFrom<0 | 1>(0, 1),
    outcome: fc.constantFrom<CopyOutcome>(
      'ok_sync',
      'ok_async',
      'fail_sync',
      'fail_async',
    ),
    postWaitMs: fc.constantFrom<0 | 150>(0, 150),
  }),
  fc.record({ kind: fc.constant('settle_write' as const) }),
  fc.record({ kind: fc.constant('settle_read' as const) }),
  fc.record({
    kind: fc.constant('external_copy' as const),
    text: externalCopyArb,
  }),
  fc.record({
    kind: fc.constant('set_write_refusal' as const),
    refuse: fc.boolean(),
  }),
  fc.record({
    kind: fc.constant('set_read_mode' as const),
    mode: fc.constantFrom<'normal' | 'refuse' | 'stall' | 'defer'>(
      'normal',
      'refuse',
      'stall',
      'defer',
    ),
  }),
  fc.record({ kind: fc.constant('extend' as const) }),
  fc.record({
    kind: fc.constant('click_link' as const),
    target: fc.constantFrom<LinkTarget>(
      'hide',
      'back',
      'nav',
      'new_tab',
      'download',
      'hash',
    ),
    modifier: fc.constantFrom<ClickModifier>(
      'none',
      'left',
      'ctrl',
      'meta',
      'shift',
      'alt',
      'middle',
    ),
    postWaitMs: fc.constantFrom<0 | 150>(0, 150),
  }),
  fc.record({
    kind: fc.constant('submit_form' as const),
    target: fc.constantFrom<FormTarget>('external', 'internal'),
  }),
  fc.record({
    kind: fc.constant('use_value' as const),
    postWaitMs: fc.constantFrom<0 | 150>(0, 150),
  }),
  fc.record({ kind: fc.constant('pagehide' as const) }),
  fc.record({
    kind: fc.constant('gesture' as const),
    event: fc.constantFrom<Exclude<ReturnEvent, 'none'>>(
      'visibility_visible',
      'visibility_hidden',
      'focus',
      'pointerdown',
      'keydown',
    ),
  }),
)

export const revealHistoryArb: fc.Arbitrary<RevealHistory> = fc.record({
  mode: fc.constantFrom<PanelMode>('plain', 'typed', 'copy_only', 'generator'),
  clearAfterAttr: fc.constantFrom<ClearAfterAttr>(
    '30',
    '25',
    '20',
    '15',
    '5',
    '0',
    '-5',
    '',
    'abc',
    'missing',
  ),
  clipboardMode: fc.constantFrom<ClipboardMode>(
    'full',
    'no_read',
    'refuse_read',
    'no_clipboard',
  ),
  lineBreaks: fc.constantFrom<LineBreaks>('lf', 'crlf'),
  openerMode: fc.constantFrom<OpenerMode>(
    'none',
    'cross_origin',
    'cross_origin_throws',
    'same_origin_present',
    'same_origin_missing',
    'same_origin_closed',
  ),
  useTarget: fc.constantFrom<'' | 'value' | 'passphrase'>(
    '',
    'value',
    'passphrase',
  ),
  initialFocus: fc.constantFrom<InitialFocus>('none', 'copy', 'outside'),
  hasStatusRegion: fc.boolean(),
  secretA: secretValueArb,
  secretB: secretValueArb,
  actions: fc.array(revealActionArb, { minLength: 1, maxLength: 10 }),
})

// ---------------------------------------------------------------------------
// Observations (plain data only)
// ---------------------------------------------------------------------------

export interface StepObservation {
  step: number
  action: string
  fieldHidden: Array<boolean>
  fieldValues: Array<string>
  fieldDefaultValues: Array<string>
  fieldTexts: Array<string>
  copyHidden: Array<boolean>
  extendHidden: boolean | null
  useHidden: boolean | null
  countdownHidden: boolean
  secsText: string
  statusText: string
  announceText: string
  announceHistory: Array<string>
  statusHistory: Array<string>
  clipboardText: string
  clipboardWrites: Array<string>
  clipboardReads: number
  assigned: Array<string>
  externalFormSubmits: number
  internalFormSubmits: number
  defaultPrevented: boolean | null
  openerTargetValue: string | null
  windowClosed: boolean
  activeElementId: string | null
  activeTimers: number
}

export interface ErrorObservation {
  syncError: string | null
  unhandledRejections: Array<string>
}

// ---------------------------------------------------------------------------
// Virtual browser DOM, fake clock, and deferred clipboard for Vite-loaded app.js
// ---------------------------------------------------------------------------

interface CompoundSelector {
  tag: string
  cls?: string
  attr?: string
  val?: string
}

function parseCompound(text: string): CompoundSelector {
  const m = /^([a-z0-9]*)(?:\.([\w-]+))?(?:\[([\w-]+)(?:="([^"]*)")?\])?$/.exec(
    text,
  )
  if (!m) throw new Error(`stub selector not supported: ${text}`)
  return { tag: m[1] || '', cls: m[2], attr: m[3], val: m[4] }
}

function matches(el: StubElement, c: CompoundSelector): boolean {
  if (c.tag && el.tagName !== c.tag) return false
  if (c.cls && !el.className.split(/\s+/).includes(c.cls)) return false
  if (c.attr && !el.hasAttribute(c.attr)) return false
  if (c.val !== undefined && el.getAttribute(c.attr!) !== c.val) return false
  return true
}

class StubElement {
  ownerDocument: StubDocument
  tagName: string
  attrs = new Map<string, string>()
  children: Array<StubElement> = []
  parentNode: StubElement | null = null
  listeners: Record<string, Array<(e: StubEvent) => void>> = {}
  hidden = false
  value = ''
  defaultValue = ''
  scrollWidth = 0
  clientWidth = 0
  texts: Array<string> = []
  private _text = ''
  submitted = 0
  keyringSay: number | undefined

  constructor(
    doc: StubDocument,
    tag: string,
    attrs: Record<string, string | boolean | number> = {},
    children: Array<StubElement> = [],
  ) {
    this.ownerDocument = doc
    this.tagName = tag
    for (const [k, v] of Object.entries(attrs)) {
      if (k === 'hidden') this.hidden = !!v
      else if (k === 'scrollWidth' || k === 'clientWidth') this[k] = Number(v)
      else if (k === 'text') this._text = String(v)
      else if (k === 'value') {
        this.value = String(v)
        this.defaultValue = String(v)
        this._text = String(v)
      } else this.setAttribute(k, String(v))
    }
    for (const c of children) this.appendChild(c)
  }

  get className(): string {
    return this.getAttribute('class') || ''
  }
  set className(v: string) {
    this.setAttribute('class', v)
  }
  get id(): string | null {
    return this.getAttribute('id')
  }
  get href(): string | null {
    return this.getAttribute('href')
  }
  get textContent(): string {
    return this._text + this.children.map((c) => c.textContent).join('')
  }
  set textContent(v: string) {
    this._text = String(v)
    this.children = []
    this.texts.push(this._text)
  }
  getAttribute(k: string): string | null {
    return this.attrs.has(k) ? this.attrs.get(k)! : null
  }
  setAttribute(k: string, v: string): void {
    this.attrs.set(k, String(v))
  }
  hasAttribute(k: string): boolean {
    return this.attrs.has(k)
  }
  removeAttribute(k: string): void {
    this.attrs.delete(k)
  }
  appendChild(c: StubElement): StubElement {
    return this.insertBefore(c, null)
  }
  insertBefore(c: StubElement, ref: StubElement | null): StubElement {
    if (c.parentNode) {
      const idx = c.parentNode.children.indexOf(c)
      if (idx >= 0) c.parentNode.children.splice(idx, 1)
    }
    c.parentNode = this
    const i = ref ? this.children.indexOf(ref) : -1
    if (i === -1) this.children.push(c)
    else this.children.splice(i, 0, c)
    return c
  }
  get firstChild(): StubElement | null {
    return this.children[0] || null
  }
  get nextElementSibling(): StubElement | null {
    if (!this.parentNode) return null
    const sibs = this.parentNode.children
    return sibs[sibs.indexOf(this) + 1] || null
  }
  *descendants(): Generator<StubElement> {
    for (const c of this.children) {
      yield c
      yield* c.descendants()
    }
  }
  contains(other: StubElement | null): boolean {
    for (let n = other; n; n = n.parentNode) if (n === this) return true
    return false
  }
  querySelectorAll(sel: string): Array<StubElement> {
    if (sel === '*') return [...this.descendants()]
    const parts = sel.trim().split(/\s+/).map(parseCompound)
    const last = parts[parts.length - 1]!
    const found: Array<StubElement> = []
    for (const el of this.descendants()) {
      if (!matches(el, last)) continue
      let i = parts.length - 2
      for (
        let n = el.parentNode;
        n && n !== this.parentNode && i >= 0;
        n = n.parentNode
      ) {
        if (matches(n, parts[i]!)) i -= 1
      }
      if (i < 0) found.push(el)
    }
    return found
  }
  querySelector(sel: string): StubElement | null {
    return this.querySelectorAll(sel)[0] || null
  }
  addEventListener(type: string, fn: (e: StubEvent) => void): void {
    ;(this.listeners[type] ||= []).push(fn)
  }
  dispatch(type: string, extra: Partial<StubEvent> = {}): StubEvent {
    const event: StubEvent = {
      type,
      target: this,
      defaultPrevented: false,
      preventDefault() {
        event.defaultPrevented = true
      },
      ...extra,
    }
    for (const fn of this.listeners[type] || []) fn(event)
    return event
  }
  click(extra: Partial<StubEvent> = {}): StubEvent {
    return this.dispatch('click', extra)
  }
  focus(): void {
    this.ownerDocument.activeElement = this
  }
  submit(): void {
    this.submitted += 1
  }
}

interface StubEvent {
  type: string
  target: unknown
  defaultPrevented: boolean
  preventDefault: () => void
  ctrlKey?: boolean
  metaKey?: boolean
  shiftKey?: boolean
  altKey?: boolean
  button?: number
}

interface StubDocument {
  activeElement: StubElement | null
  visibilityState: string
  listeners: Record<string, Array<(e: StubEvent) => void>>
  body: StubElement
  createElement: (tag: string) => StubElement
  getElementById: (id: string) => StubElement | null
  querySelector: (s: string) => StubElement | null
  querySelectorAll: (s: string) => Array<StubElement>
  addEventListener: (type: string, fn: (e: StubEvent) => void) => void
  dispatch: (type: string, extra?: Partial<StubEvent>) => StubEvent
}

class VirtualClock {
  now = 1_000_000
  timers = new Map<number, { fn: () => void; at: number; every: number }>()
  next = 1
  fired = 0

  add(fn: () => void, ms: number | undefined, repeat: boolean): number {
    const id = this.next++
    const delay = Math.max(0, Number(ms) || 0)
    this.timers.set(id, { fn, at: this.now + delay, every: repeat ? delay : 0 })
    return id
  }
  clear(id: number): void {
    this.timers.delete(id)
  }
  advance(ms: number): void {
    const end = this.now + ms
    for (;;) {
      let first:
        | [number, { fn: () => void; at: number; every: number }]
        | null = null
      for (const entry of this.timers) {
        if (entry[1].at <= end && (!first || entry[1].at < first[1].at))
          first = entry
      }
      if (!first) break
      const [id, t] = first
      this.now = t.at
      if (t.every) t.at += t.every
      else this.timers.delete(id)
      this.fired += 1
      if (this.fired > 2000) throw new Error('virtual clock timer spin')
      t.fn()
    }
    this.now = end
  }
  skip(ms: number): void {
    this.now += ms
    for (const t of this.timers.values()) if (t.at < this.now) t.at = this.now
  }
}

interface PendingWrite {
  text: string
  succeed: boolean
  resolve: () => void
  reject: (err: Error) => void
}

class VirtualClipboard {
  text = ''
  writes: Array<string> = []
  reads = 0
  refuseWrites = false
  readMode: 'normal' | 'refuse' | 'stall' | 'defer' = 'normal'
  nextCopyOutcome: CopyOutcome = 'ok_sync'
  inCopyClick = false
  pendingWrites: Array<PendingWrite> = []
  pendingReads: Array<() => void> = []
  readText?: () => Promise<string>

  constructor(
    mode: ClipboardMode,
    private readonly lineBreaks: LineBreaks,
  ) {
    if (mode === 'refuse_read') this.readMode = 'refuse'
    if (mode !== 'no_read' && mode !== 'no_clipboard') {
      this.readText = () => {
        this.reads += 1
        if (this.readMode === 'stall') return new Promise<string>(() => {})
        if (this.readMode === 'refuse') return Promise.reject(new Error('denied'))
        if (this.readMode === 'defer') {
          // Per the W3C Clipboard API, readText snapshots clipboard data before
          // asynchronous delivery; a concurrent write can land before resolution.
          const captured = this.text
          return new Promise<string>((resolve, reject) => {
            this.pendingReads.push(() => {
              if (this.readMode === 'refuse') reject(new Error('denied'))
              else resolve(captured)
            })
          })
        }
        return Promise.resolve(this.text)
      }
    }
  }

  writeText(t: string): Promise<void> {
    if (this.inCopyClick) {
      const outcome = this.nextCopyOutcome
      if (outcome === 'fail_sync' || this.refuseWrites) {
        return Promise.reject(new Error('copy refused'))
      }
      if (outcome === 'ok_sync') {
        this.land(t)
        return Promise.resolve()
      }
      return new Promise<void>((resolve, reject) => {
        this.pendingWrites.push({
          text: t,
          succeed: outcome === 'ok_async',
          resolve,
          reject,
        })
      })
    }
    if (this.refuseWrites) return Promise.reject(new Error('not focused'))
    this.land(t)
    return Promise.resolve()
  }

  private land(t: string): void {
    this.writes.push(t)
    this.text = kept(t, this.lineBreaks)
  }

  settleNextWrite(): boolean {
    const w = this.pendingWrites.shift()
    if (!w) return false
    if (w.succeed && !this.refuseWrites) {
      this.land(w.text)
      w.resolve()
    } else {
      w.reject(new Error('async copy refused'))
    }
    return true
  }

  settleNextRead(): boolean {
    const r = this.pendingReads.shift()
    if (!r) return false
    r()
    return true
  }
}

async function flushMicrotasks(): Promise<void> {
  for (let i = 0; i < 12; i++) {
    await Promise.resolve()
  }
}

export interface DriverHooks {
  /** Optional hook for Law 5 calibration to inject a real unhandled rejection. */
  afterFinal?: () => void
}

// ---------------------------------------------------------------------------
// Driver: executes a RevealHistory against real static/app.js loaded via Vite
// ---------------------------------------------------------------------------

export async function runRevealDriver(
  history: RevealHistory,
  observe: (checkpoint: string, value: unknown) => void,
  hooks?: DriverHooks,
): Promise<void> {
  const clock = new VirtualClock()
  const clipboard =
    history.clipboardMode === 'no_clipboard'
      ? null
      : new VirtualClipboard(history.clipboardMode, history.lineBreaks)

  const doc: StubDocument = {
    activeElement: null,
    visibilityState: 'visible',
    listeners: {},
    body: null as unknown as StubElement,
    createElement: (tag: string) => new StubElement(doc, tag),
    getElementById: (id: string) =>
      doc.body.querySelectorAll('*').find((e) => e.id === id) || null,
    querySelector: (s: string) => doc.body.querySelector(s),
    querySelectorAll: (s: string) => doc.body.querySelectorAll(s),
    addEventListener(type: string, fn: (e: StubEvent) => void) {
      ;(doc.listeners[type] ||= []).push(fn)
    },
    dispatch(type: string, extra: Partial<StubEvent> = {}): StubEvent {
      const event: StubEvent = {
        type,
        target: doc,
        defaultPrevented: false,
        preventDefault() {
          event.defaultPrevented = true
        },
        ...extra,
      }
      for (const fn of doc.listeners[type] || []) fn(event)
      return event
    },
  }

  const h = (
    tag: string,
    attrs: Record<string, string | boolean | number> = {},
    children: Array<StubElement> = [],
  ) => new StubElement(doc, tag, attrs, children)

  const panelAttrs: Record<string, string | boolean> = { 'data-reveal': '' }
  if (history.clearAfterAttr !== 'missing') {
    panelAttrs['data-clear-after'] = history.clearAfterAttr
  }

  const fieldNodes: Array<StubElement> =
    history.mode === 'typed'
      ? [
          h('input', {
            id: 'field-a',
            'data-secret-value': '',
            value: history.secretA,
          }),
          h('button', {
            id: 'copy-0',
            'data-copy': 'field-a',
            hidden: true,
            text: 'Copy Field A',
          }),
          h('input', {
            id: 'field-b',
            'data-secret-value': '',
            value: history.secretB,
          }),
          h('button', {
            id: 'copy-1',
            'data-copy': 'field-b',
            hidden: true,
            text: 'Copy Field B',
          }),
        ]
      : [
          h(history.mode === 'copy_only' ? 'input' : 'textarea', {
            id: 'secret-value',
            'data-secret-value': '',
            value: history.secretA,
          }),
          h('button', {
            id: 'copy-0',
            'data-copy': history.mode === 'plain' ? 'secret-value' : '',
            hidden: true,
            text: 'Copy',
          }),
        ]

  const hideHref =
    history.mode === 'generator' ? '/generator' : '/secrets/db'

  const actionNodes: Array<StubElement> = []
  if (history.mode !== 'copy_only') {
    actionNodes.push(
      h('button', {
        id: 'extend-btn',
        'data-extend': '',
        hidden: true,
        text: 'Show for longer',
      }),
    )
  }
  if (history.mode === 'generator') {
    actionNodes.push(
      h('button', {
        id: 'use-btn',
        'data-use-value': history.useTarget,
        hidden: true,
        text: 'Use this value',
      }),
    )
  }
  actionNodes.push(
    h('a', { id: 'hide-link', href: hideHref, 'data-hide-link': '', text: 'Hide' }),
  )
  if (history.hasStatusRegion) {
    actionNodes.push(
      h('span', { id: 'copy-status', role: 'status', 'data-copy-status': '' }),
    )
  }

  const internalForm = h('form', {
    id: 'in-panel',
    method: 'post',
    action: '/noop',
  })

  const panel = h('section', panelAttrs, [
    ...fieldNodes,
    h('div', { class: 'actions' }, actionNodes),
    internalForm,
    h('p', { id: 'countdown', 'data-countdown': '', hidden: true }, [
      h('span', { id: 'countdown-secs', 'data-countdown-secs': '', text: '30' }),
      h('span', {
        id: 'countdown-announce',
        role: 'status',
        'data-countdown-announce': '',
      }),
    ]),
  ])

  const backLink = h('a', { id: 'back', href: '/secrets/db', text: 'Back' })
  const navLink = h('a', { id: 'nav', href: '/expiry', text: 'Expiry' })
  const newTabLink = h('a', {
    id: 'new-tab',
    href: '/docs',
    target: '_blank',
    text: 'Docs',
  })
  const downloadLink = h('a', {
    id: 'dl',
    href: '/cert.cer',
    download: '',
    text: 'Download',
  })
  const hashLink = h('a', { id: 'skip', href: '#main', text: 'Skip' })
  const externalForm = h('form', {
    id: 'sign-out',
    method: 'post',
    action: '/auth/sign-out',
  })
  const outsideBtn = h('button', { id: 'outside', text: 'Outside' })

  const main = h('main', { id: 'main' }, [
    outsideBtn,
    backLink,
    navLink,
    newTabLink,
    downloadLink,
    hashLink,
    externalForm,
    panel,
  ])
  doc.body = h('body', {}, [main])

  const openerTarget = { value: '' }
  const expectedTargetId = history.useTarget || 'value'
  let opener: Record<string, unknown> | null = null
  if (history.openerMode === 'cross_origin') {
    opener = {
      closed: false,
      location: { origin: 'https://elsewhere.example' },
      document: { getElementById: () => openerTarget },
    }
  } else if (history.openerMode === 'cross_origin_throws') {
    opener = {
      closed: false,
      get location() {
        throw new Error(
          'Blocked a frame with origin from accessing a cross-origin frame.',
        )
      },
    }
  } else if (history.openerMode === 'same_origin_present') {
    opener = {
      closed: false,
      location: { origin: 'https://keyring.example' },
      document: {
        getElementById: (id: string) =>
          id === expectedTargetId ? openerTarget : null,
      },
    }
  } else if (history.openerMode === 'same_origin_missing') {
    opener = {
      closed: false,
      location: { origin: 'https://keyring.example' },
      document: { getElementById: () => null },
    }
  } else if (history.openerMode === 'same_origin_closed') {
    opener = {
      closed: true,
      location: { origin: 'https://keyring.example' },
      document: { getElementById: () => openerTarget },
    }
  }

  const assigned: Array<string> = []
  const winListeners: Record<string, Array<(e: StubEvent) => void>> = {}
  const win = {
    listeners: winListeners,
    opener,
    closed: false,
    location: {
      origin: 'https://keyring.example',
      assign: (u: string) => {
        assigned.push(u)
      },
    },
    close() {
      win.closed = true
    },
    addEventListener(type: string, fn: (e: StubEvent) => void) {
      ;(winListeners[type] ||= []).push(fn)
    },
    dispatch(type: string, extra: Partial<StubEvent> = {}): StubEvent {
      const event: StubEvent = {
        type,
        target: win,
        defaultPrevented: false,
        preventDefault() {
          event.defaultPrevented = true
        },
        ...extra,
      }
      for (const fn of winListeners[type] || []) fn(event)
      return event
    },
  }

  // Save globals and swap cleanly for the duration of this history
  const realSetImmediate = globalThis.setImmediate
  const g = globalThis as Record<string, unknown>
  const saved = {
    document: g.document,
    window: g.window,
    navigator: Object.getOwnPropertyDescriptor(globalThis, 'navigator'),
    setTimeout: g.setTimeout,
    clearTimeout: g.clearTimeout,
    setInterval: g.setInterval,
    clearInterval: g.clearInterval,
    DateNow: Date.now,
  }

  const unhandled: Array<string> = []
  const onUnhandled = (reason: unknown) => {
    unhandled.push(reason instanceof Error ? reason.message : String(reason))
  }
  process.on('unhandledRejection', onUnhandled)

  let syncError: string | null = null

  try {
    g.document = doc
    g.window = win
    Object.defineProperty(globalThis, 'navigator', {
      value: { clipboard: clipboard ?? {} },
      configurable: true,
      writable: true,
    })
    g.setTimeout = (fn: () => void, ms?: number) => clock.add(fn, ms, false)
    g.clearTimeout = (id: number) => clock.clear(id)
    g.setInterval = (fn: () => void, ms?: number) => clock.add(fn, ms, true)
    g.clearInterval = (id: number) => clock.clear(id)
    Date.now = () => clock.now

    // Reset Vitest module cache so static/app.js re-executes cleanly under
    // oracle-gaps's Vite transform plugin on every history.
    vi.resetModules()
    try {
      await import('../../static/app.js')
    } catch (err) {
      syncError = err instanceof Error ? err.message : String(err)
    }

    const fields = panel.querySelectorAll('[data-secret-value]')
    const copies = panel.querySelectorAll('[data-copy]')
    const extendBtn = panel.querySelector('[data-extend]')
    const useBtn = panel.querySelector('[data-use-value]')
    const hideLink = panel.querySelector('[data-hide-link]')!
    const statusEl = panel.querySelector('[data-copy-status]')
    const countdownEl = panel.querySelector('[data-countdown]')!
    const secsEl = panel.querySelector('[data-countdown-secs]')!
    const announceEl = panel.querySelector('[data-countdown-announce]')!

    if (history.initialFocus === 'copy' && copies[0] && !copies[0].hidden) {
      copies[0].focus()
    } else if (history.initialFocus === 'outside') {
      outsideBtn.focus()
    }

    const snapshot = (
      step: number,
      action: string,
      defaultPrevented: boolean | null,
    ): StepObservation => ({
      step,
      action,
      fieldHidden: fields.map((f) => f.hidden),
      fieldValues: fields.map((f) => f.value),
      fieldDefaultValues: fields.map((f) => f.defaultValue),
      fieldTexts: fields.map((f) => f.textContent),
      copyHidden: copies.map((c) => c.hidden),
      extendHidden: extendBtn ? extendBtn.hidden : null,
      useHidden: useBtn ? useBtn.hidden : null,
      countdownHidden: countdownEl.hidden,
      secsText: secsEl.textContent,
      statusText: statusEl ? statusEl.textContent : '',
      announceText: announceEl.textContent,
      announceHistory: [...announceEl.texts],
      statusHistory: statusEl ? [...statusEl.texts] : [],
      clipboardText: clipboard ? clipboard.text : '',
      clipboardWrites: clipboard ? [...clipboard.writes] : [],
      clipboardReads: clipboard ? clipboard.reads : 0,
      assigned: [...assigned],
      externalFormSubmits: externalForm.submitted,
      internalFormSubmits: internalForm.submitted,
      defaultPrevented,
      openerTargetValue:
        history.openerMode === 'same_origin_present' ? openerTarget.value : null,
      windowClosed: win.closed,
      activeElementId: doc.activeElement ? doc.activeElement.id : null,
      activeTimers: clock.timers.size,
    })

    // Let initial 100 ms opening announcement settle
    clock.advance(150)
    await flushMicrotasks()
    observe('init', snapshot(0, 'init', null))

    const links: Record<LinkTarget, StubElement> = {
      hide: hideLink,
      back: backLink,
      nav: navLink,
      new_tab: newTabLink,
      download: downloadLink,
      hash: hashLink,
    }

    const modExtra = (m: ClickModifier): Partial<StubEvent> => {
      if (m === 'ctrl') return { ctrlKey: true }
      if (m === 'meta') return { metaKey: true }
      if (m === 'shift') return { shiftKey: true }
      if (m === 'alt') return { altKey: true }
      if (m === 'middle') return { button: 1 }
      if (m === 'left') return { button: 0 }
      return {}
    }

    const dispatchReturn = (ev: ReturnEvent) => {
      if (ev === 'visibility_visible') {
        doc.visibilityState = 'visible'
        doc.dispatch('visibilitychange')
      } else if (ev === 'visibility_hidden') {
        doc.visibilityState = 'hidden'
        doc.dispatch('visibilitychange')
      } else if (ev === 'focus') {
        win.dispatch('focus')
      } else if (ev === 'pointerdown') {
        doc.dispatch('pointerdown')
      } else if (ev === 'keydown') {
        doc.dispatch('keydown')
      }
    }

    for (let i = 0; i < history.actions.length; i++) {
      const a = history.actions[i]!
      let prevented: boolean | null = null
      try {
        switch (a.kind) {
          case 'tick': {
            clock.advance(a.seconds * 1000)
            await flushMicrotasks()
            clock.advance(150)
            await flushMicrotasks()
            break
          }
          case 'advance_ms': {
            clock.advance(a.ms)
            await flushMicrotasks()
            break
          }
          case 'skip': {
            clock.skip(a.seconds * 1000)
            dispatchReturn(a.returnVia)
            await flushMicrotasks()
            clock.advance(150)
            await flushMicrotasks()
            break
          }
          case 'copy': {
            const btn = copies[a.fieldIndex] ?? copies[0]
            if (btn && !btn.hidden && clipboard) {
              clipboard.nextCopyOutcome = a.outcome
              clipboard.inCopyClick = true
              try {
                btn.click()
              } finally {
                clipboard.inCopyClick = false
              }
              await flushMicrotasks()
              if (a.postWaitMs > 0) {
                clock.advance(a.postWaitMs)
                await flushMicrotasks()
              }
            }
            break
          }
          case 'settle_write': {
            if (clipboard && clipboard.settleNextWrite()) {
              await flushMicrotasks()
              clock.advance(150)
              await flushMicrotasks()
            }
            break
          }
          case 'settle_read': {
            if (clipboard && clipboard.settleNextRead()) {
              await flushMicrotasks()
              clock.advance(150)
              await flushMicrotasks()
            }
            break
          }
          case 'external_copy': {
            if (clipboard) {
              clipboard.text = a.text
            }
            break
          }
          case 'set_write_refusal': {
            if (clipboard) {
              clipboard.refuseWrites = a.refuse
            }
            break
          }
          case 'set_read_mode': {
            if (clipboard) {
              clipboard.readMode = a.mode
            }
            break
          }
          case 'extend': {
            if (extendBtn && !extendBtn.hidden) {
              extendBtn.click()
              await flushMicrotasks()
              clock.advance(150)
              await flushMicrotasks()
            }
            break
          }
          case 'click_link': {
            const link = links[a.target]
            const ev = link.click(modExtra(a.modifier))
            prevented = ev.defaultPrevented
            await flushMicrotasks()
            if (a.postWaitMs > 0) {
              clock.advance(a.postWaitMs)
              await flushMicrotasks()
            }
            break
          }
          case 'submit_form': {
            const form = a.target === 'external' ? externalForm : internalForm
            const ev = form.dispatch('submit')
            prevented = ev.defaultPrevented
            await flushMicrotasks()
            clock.advance(150)
            await flushMicrotasks()
            break
          }
          case 'use_value': {
            if (useBtn && !useBtn.hidden) {
              useBtn.click()
              await flushMicrotasks()
              if (a.postWaitMs > 0) {
                clock.advance(a.postWaitMs)
                await flushMicrotasks()
              }
            }
            break
          }
          case 'pagehide': {
            win.dispatch('pagehide')
            await flushMicrotasks()
            clock.advance(150)
            await flushMicrotasks()
            break
          }
          case 'gesture': {
            dispatchReturn(a.event)
            await flushMicrotasks()
            clock.advance(150)
            await flushMicrotasks()
            break
          }
        }
      } catch (err) {
        if (!syncError) {
          syncError = err instanceof Error ? err.message : String(err)
        }
      }

      observe(`step:${i + 1}`, snapshot(i + 1, a.kind, prevented))
    }

    // Drain any remaining async writes and deferred reads, then advance 2 seconds
    // so 1.5 s exit timers and live-region 100 ms announcements settle deterministically.
    if (clipboard) {
      let progress = true
      while (progress) {
        progress = false
        while (clipboard.settleNextWrite()) {
          progress = true
          await flushMicrotasks()
        }
        while (clipboard.settleNextRead()) {
          progress = true
          await flushMicrotasks()
        }
      }
    }
    clock.advance(2000)
    await flushMicrotasks()
    observe('final', snapshot(history.actions.length + 1, 'final', null))

    if (hooks?.afterFinal) {
      hooks.afterFinal()
    }

    // Yield a real host event-loop turn while the unhandledRejection listener
    // is still installed so Node delivers any late unhandled rejections.
    await new Promise<void>((resolve) => realSetImmediate(resolve))

    const errObs: ErrorObservation = {
      syncError,
      unhandledRejections: unhandled,
    }
    observe('errors', errObs)
  } finally {
    process.off('unhandledRejection', onUnhandled)
    g.document = saved.document
    g.window = saved.window
    if (saved.navigator) {
      Object.defineProperty(globalThis, 'navigator', saved.navigator)
    }
    g.setTimeout = saved.setTimeout
    g.clearTimeout = saved.clearTimeout
    g.setInterval = saved.setInterval
    g.clearInterval = saved.clearInterval
    Date.now = saved.DateNow
  }
}

// ---------------------------------------------------------------------------
// Independent reference model (pure function of RevealHistory; imports nothing
// from production).
// ---------------------------------------------------------------------------

export interface StepExpectation {
  step: number
  visible: boolean
  effectiveDelay: number
  expectedSecsText: string
  copyShown: boolean
  useShown: boolean
  expectFocusOnHideLink: boolean
  clipboardExpectation: 'cleared' | 'preserved' | 'any'
  expectedExternalText: string | null
  /** Exact clipboard text expected immediately after a Copy write lands while visible. */
  expectedCopiedPayload: string | null
  expectedDefaultPrevented: boolean | null
  expectedAssigned: Array<string>
  minExternalSubmits: number
  expectedOpenerValue: string | null
  expectedWindowClosed: boolean | null
  /** Always true when Use this value clicked with a missing/closed opener, regardless of status region. */
  expectVisibleAfterUseGone: boolean
  expectedUseGoneStatus: boolean
  /** Expected status text on a settled successful Use this value handoff (when status region exists). */
  expectedUseSuccessStatus: 'exact_base' | 'exact_cleared' | 'prefix_base' | null
  expectedReadCount: number
  forbidZeroSecWarn: boolean
  forbidShowForLongerWarn: boolean
  forbidCopiedStatusWhileHidden: boolean
  mustHaveHidden: boolean
}

export interface RevealModelOutput {
  effectiveDelay: number
  steps: Array<StepExpectation>
  finalExpectation: StepExpectation
  reachedStates: Array<string>
}

export function effectiveDelayOf(attr: ClearAfterAttr): number {
  if (attr === 'missing') return 30
  const n = parseInt(attr, 10)
  return n > 0 ? n : 30
}

/** Actions that put nothing new in the status region while the panel shows. */
const SAYS_NOTHING: ReadonlySet<RevealAction['kind']> = new Set([
  'tick',
  'advance_ms',
  'external_copy',
  'set_write_refusal',
  'set_read_mode',
  'extend',
])

export function modelReveal(history: RevealHistory): RevealModelOutput {
  const delay = effectiveDelayOf(history.clearAfterAttr)
  const hasClipboard = history.clipboardMode !== 'no_clipboard'
  const hasReadText =
    history.clipboardMode !== 'no_read' &&
    history.clipboardMode !== 'no_clipboard'
  const hasExtend = history.mode !== 'copy_only'
  const hasUse = history.mode === 'generator'
  const sameOriginOpener =
    history.openerMode === 'same_origin_present' ||
    history.openerMode === 'same_origin_missing' ||
    history.openerMode === 'same_origin_closed'

  const fieldVals =
    history.mode === 'typed'
      ? [history.secretA, history.secretB]
      : [history.secretA]

  const reached = new Set<string>()
  if (
    history.clearAfterAttr === '-5' ||
    history.clearAfterAttr === '0' ||
    history.clearAfterAttr === '' ||
    history.clearAfterAttr === 'abc' ||
    history.clearAfterAttr === 'missing'
  ) {
    reached.add('invalid-clear-after-fallback')
  }
  if (history.clearAfterAttr === '0') reached.add('zero-clear-after-fallback')
  if (history.mode === 'copy_only') reached.add('copy-only-panel')
  if (history.mode === 'typed') reached.add('typed-panel')
  if (!hasClipboard) reached.add('no-clipboard')
  if (history.clipboardMode === 'no_read') reached.add('no-read-clipboard')
  if (history.clipboardMode === 'refuse_read')
    reached.add('refuse-read-clipboard')
  if (history.openerMode === 'cross_origin_throws')
    reached.add('cross-origin-throws')
  if (!history.hasStatusRegion) reached.add('missing-status-region')

  // 1. Panel state
  let now = 1_000_000
  let visible = true
  let deadline = now + delay * 1000
  let secsText = String(delay)
  let focusInsidePanel = history.initialFocus === 'copy' && hasClipboard
  let expectFocusOnHideLink = false
  let timerNext = now + 1000

  // 2. Clipboard state
  const keep = (text: string) => kept(text, history.lineBreaks)
  let clipText = ''
  let refuseWrites = false
  let readMode: 'normal' | 'refuse' | 'stall' | 'defer' =
    history.clipboardMode === 'refuse_read' ? 'refuse' : 'normal'
  let trackedValue: string | null = null
  let clipState: 'idle' | 'owned' | 'needs_retry' = 'idle'
  let clearStalled = false
  let clearInFlight = false
  let deferredCapturedText: string | null = null
  let readCount = 0
  const pendingWrites: Array<{ text: string; succeed: boolean }> = []
  let externalText: string | null = null
  let userOverwroteAfterOwn = false

  // 3. Exit state (links, forms, generator close)
  interface PendingExit {
    kind: 'link' | 'form' | 'close'
    href?: string
    deadline: number
    fired: boolean
  }
  const exits: Array<PendingExit> = []
  const assignedList: Array<string> = []
  let externalSubmits = 0
  let openerValue = ''
  let windowClosed = false
  let hiddenAtSomePoint = false
  let useHandoffSettledStatus:
    | 'exact_base'
    | 'exact_cleared'
    | 'prefix_base'
    | null = null
  let useHandoffPending = false
  // When the live region has said that the form is gone: 100 ms after the
  // click, as for everything it says. Owed from then on, until something else
  // may be said.
  let goneDue: number | null = null

  const finishClearWithReadResult = (holdsOurs: boolean): boolean => {
    clearInFlight = false
    deferredCapturedText = null
    if (!holdsOurs) {
      clipState = 'idle'
      clearStalled = false
      if (useHandoffPending) {
        useHandoffPending = false
        useHandoffSettledStatus = 'exact_base'
      }
      return true
    }
    if (refuseWrites) {
      clipState = 'needs_retry'
      clearStalled = false
      reached.add('refused-clear')
      if (useHandoffPending) {
        useHandoffPending = false
        useHandoffSettledStatus = 'prefix_base'
      }
      return true
    }
    clipText = ''
    clipState = 'idle'
    clearStalled = false
    userOverwroteAfterOwn = false
    reached.add('clipboard-cleared')
    if (useHandoffPending) {
      useHandoffPending = false
      useHandoffSettledStatus = 'exact_cleared'
    }
    return true
  }

  const clearAttempt = (): boolean => {
    if (clearInFlight) {
      reached.add('dedup-concurrent-clear')
      return false
    }
    if (clipState === 'idle' && pendingWrites.length === 0) {
      if (useHandoffPending) {
        useHandoffPending = false
        useHandoffSettledStatus = 'exact_base'
      }
      return true
    }
    if (pendingWrites.length > 0) {
      return false
    }
    if (clearStalled) {
      return false
    }
    if (hasReadText) {
      readCount += 1
      if (readMode === 'stall') {
        clearStalled = true
        clearInFlight = true
        return false
      }
      if (readMode === 'defer') {
        clearInFlight = true
        deferredCapturedText = clipText
        return false
      }
      if (readMode === 'refuse') {
        return finishClearWithReadResult(true)
      }
      const holdsOurs = trackedValue !== null && clipText === keep(trackedValue)
      return finishClearWithReadResult(holdsOurs)
    }
    return finishClearWithReadResult(true)
  }

  const flushExits = (nowMs: number, clearDone: boolean) => {
    for (const ex of exits) {
      if (ex.fired) continue
      if (clearDone || nowMs >= ex.deadline) {
        ex.fired = true
        if (ex.kind === 'link') assignedList.push(ex.href!)
        else if (ex.kind === 'form') externalSubmits += 1
        else if (ex.kind === 'close') windowClosed = true
      }
    }
  }

  const settleDeferredRead = (nowMs: number): boolean => {
    if (!clearInFlight || clearStalled) return false
    const snapshot = deferredCapturedText ?? clipText
    const holdsOurs =
      readMode === 'refuse' ||
      (trackedValue !== null && snapshot === keep(trackedValue))
    const done = finishClearWithReadResult(holdsOurs)
    flushExits(nowMs, done)
    return true
  }

  const doHide = (nowMs: number): boolean => {
    if (visible) {
      visible = false
      hiddenAtSomePoint = true
      if (focusInsidePanel) {
        expectFocusOnHideLink = true
        focusInsidePanel = false
        reached.add('focus-recovered')
      }
    }
    const done = clearAttempt()
    flushExits(nowMs, done)
    return done
  }

  const advanceVirtualTime = (ms: number) => {
    const end = now + ms
    while (visible && timerNext <= end) {
      now = timerNext
      timerNext += 1000
      const left = Math.max(0, Math.ceil((deadline - now) / 1000))
      secsText = String(left)
      if (left <= 0) {
        doHide(now)
        break
      }
    }
    now = end
    for (const ex of exits) {
      if (!ex.fired && now >= ex.deadline) {
        ex.fired = true
        if (ex.kind === 'link') assignedList.push(ex.href!)
        else if (ex.kind === 'form') externalSubmits += 1
        else if (ex.kind === 'close') windowClosed = true
      }
    }
  }

  const makeExpectation = (
    step: number,
    defaultPrevented: boolean | null,
    expectedCopiedPayload: string | null,
    expectVisibleAfterUseGone: boolean,
    checkUseSuccessStatus: boolean,
    goneSaid: boolean,
  ): StepExpectation => {
    let clipboardExpectation: 'cleared' | 'preserved' | 'any' = 'any'
    if (
      !visible &&
      pendingWrites.length === 0 &&
      !clearInFlight &&
      !clearStalled
    ) {
      if (
        clipState === 'idle' &&
        !userOverwroteAfterOwn &&
        trackedValue !== null &&
        !refuseWrites
      ) {
        clipboardExpectation = 'cleared'
      } else if (
        clipState === 'idle' &&
        userOverwroteAfterOwn &&
        externalText !== null
      ) {
        clipboardExpectation = 'preserved'
      }
    }
    return {
      step,
      visible,
      effectiveDelay: delay,
      expectedSecsText: secsText,
      copyShown: visible && hasClipboard,
      useShown: visible && hasUse && sameOriginOpener,
      expectFocusOnHideLink,
      clipboardExpectation,
      expectedExternalText: externalText,
      expectedCopiedPayload,
      expectedDefaultPrevented: defaultPrevented,
      expectedAssigned: [...assignedList],
      minExternalSubmits: externalSubmits,
      expectedOpenerValue:
        history.openerMode === 'same_origin_present' ? openerValue : null,
      expectedWindowClosed: hasUse ? windowClosed : null,
      expectVisibleAfterUseGone,
      expectedUseGoneStatus:
        goneSaid && history.hasStatusRegion,
      expectedUseSuccessStatus:
        checkUseSuccessStatus && history.hasStatusRegion
          ? useHandoffSettledStatus
          : null,
      expectedReadCount: readCount,
      forbidZeroSecWarn: true,
      forbidShowForLongerWarn: !hasExtend,
      forbidCopiedStatusWhileHidden:
        !visible &&
        pendingWrites.length === 0 &&
        !clearInFlight &&
        !clearStalled,
      mustHaveHidden: hiddenAtSomePoint,
    }
  }

  // Init (driver advances 150 ms after load)
  advanceVirtualTime(150)
  const steps: Array<StepExpectation> = [
    makeExpectation(0, null, null, false, false, false),
  ]

  for (let i = 0; i < history.actions.length; i++) {
    const a = history.actions[i]!
    let defaultPrevented: boolean | null = null
    let expectedCopiedPayload: string | null = null
    let expectVisibleAfterUseGone = false
    let checkUseSuccessStatus = false
    if (!SAYS_NOTHING.has(a.kind)) goneDue = null

    switch (a.kind) {
      case 'tick': {
        advanceVirtualTime(a.seconds * 1000)
        advanceVirtualTime(150)
        break
      }
      case 'advance_ms': {
        advanceVirtualTime(a.ms)
        break
      }
      case 'skip': {
        now += a.seconds * 1000
        if (timerNext < now) timerNext = now
        if (a.returnVia !== 'none' && a.returnVia !== 'visibility_hidden') {
          if (visible) {
            const left = Math.max(0, Math.ceil((deadline - now) / 1000))
            secsText = String(left)
            if (left <= 0) {
              reached.add('background-skip-hide')
              doHide(now)
            }
          } else if (clipState === 'needs_retry' || clearInFlight) {
            const ok = clearAttempt()
            if (ok && clipState === 'idle') reached.add('retry-cleared')
          }
        }
        advanceVirtualTime(150)
        break
      }
      case 'copy': {
        if (visible && hasClipboard) {
          const val = fieldVals[a.fieldIndex] ?? fieldVals[0]!
          // Request-time write refusal rejects every copy outcome, matching
          // VirtualClipboard.writeText().
          if (refuseWrites || a.outcome === 'fail_sync') {
            reached.add('failed-copy')
          } else if (a.outcome === 'ok_sync') {
            clipText = keep(val)
            trackedValue = val
            if (clipText !== val) reached.add('windows-line-breaks')
            clipState = 'owned'
            userOverwroteAfterOwn = false
            deadline = now + delay * 1000
            secsText = String(delay)
            expectedCopiedPayload = keep(val)
            reached.add('copied')
            if (a.postWaitMs === 0) reached.add('quick-copy-no-wait')
          } else {
            pendingWrites.push({ text: val, succeed: a.outcome === 'ok_async' })
            reached.add('pending-copy')
            if (pendingWrites.length >= 2) reached.add('multi-pending-copy')
          }
          if (a.postWaitMs > 0) advanceVirtualTime(a.postWaitMs)
        }
        break
      }
      case 'settle_write': {
        const w = pendingWrites.shift()
        if (w) {
          if (w.succeed && !refuseWrites) {
            clipText = keep(w.text)
            trackedValue = w.text
            if (clipText !== w.text) reached.add('windows-line-breaks')
            userOverwroteAfterOwn = false
            if (visible) {
              clipState = 'owned'
              deadline = now + delay * 1000
              secsText = String(delay)
              expectedCopiedPayload = keep(w.text)
            } else {
              reached.add('pending-copy-raced-hide')
              clipState = 'owned'
              if (pendingWrites.length === 0) {
                const done = clearAttempt()
                flushExits(now, done)
              }
            }
          } else {
            if (!visible && pendingWrites.length === 0) {
              if (clipState === 'owned' || clipState === 'needs_retry') {
                reached.add('failed-pending-clears-earlier')
              }
              const done = clearAttempt()
              flushExits(now, done)
            }
          }
          advanceVirtualTime(150)
        }
        break
      }
      case 'settle_read': {
        if (settleDeferredRead(now)) {
          advanceVirtualTime(150)
        }
        break
      }
      case 'external_copy': {
        if (hasClipboard) {
          clipText = a.text
          externalText = a.text
          if (clipState === 'owned' || clipState === 'needs_retry') {
            userOverwroteAfterOwn = true
            reached.add('external-overwrite')
          }
        }
        break
      }
      case 'set_write_refusal': {
        refuseWrites = a.refuse
        break
      }
      case 'set_read_mode': {
        readMode = a.mode
        break
      }
      case 'extend': {
        if (visible && hasExtend) {
          deadline = now + delay * 1000
          secsText = String(delay)
          reached.add('extended')
          advanceVirtualTime(150)
        }
        break
      }
      case 'click_link': {
        const isNav =
          a.target === 'hide' || a.target === 'back' || a.target === 'nav'
        const isNewTab = a.modifier !== 'none' && a.modifier !== 'left'
        const needsClear =
          clipState === 'owned' ||
          clipState === 'needs_retry' ||
          pendingWrites.length > 0
        if (!isNav || isNewTab) {
          defaultPrevented = false
          if (a.target === 'hide' && isNewTab)
            reached.add('modified-hide-click')
        } else if (needsClear) {
          defaultPrevented = true
          const href =
            a.target === 'hide'
              ? history.mode === 'generator'
                ? '/generator'
                : '/secrets/db'
              : a.target === 'back'
                ? '/secrets/db'
                : '/expiry'
          exits.push({
            kind: 'link',
            href,
            deadline: now + 1500,
            fired: false,
          })
          if (pendingWrites.length > 0) reached.add('pending-copy-raced-nav')
          if (hasReadText && readMode === 'stall')
            reached.add('stalled-nav-timeout')
          doHide(now)
        } else if (a.target === 'hide') {
          defaultPrevented = false
          reached.add('uncopied-hide-click')
          doHide(now)
        } else {
          defaultPrevented = false
        }
        if (a.postWaitMs > 0) advanceVirtualTime(a.postWaitMs)
        break
      }
      case 'submit_form': {
        const needsClear =
          clipState === 'owned' ||
          clipState === 'needs_retry' ||
          pendingWrites.length > 0
        if (a.target === 'external' && needsClear) {
          defaultPrevented = true
          exits.push({ kind: 'form', deadline: now + 1500, fired: false })
          reached.add('form-submit-cleared')
          doHide(now)
        } else {
          defaultPrevented = false
        }
        advanceVirtualTime(150)
        break
      }
      case 'use_value': {
        if (visible && hasUse && sameOriginOpener) {
          if (history.openerMode === 'same_origin_present') {
            openerValue = trackedValue ?? fieldVals[0]!
            const needsClear =
              clipState === 'owned' ||
              clipState === 'needs_retry' ||
              pendingWrites.length > 0
            if (needsClear && hasReadText && readMode === 'stall') {
              reached.add('use-value-stalled-close')
            } else {
              reached.add('use-value-filled')
            }
            useHandoffPending = true
            exits.push({ kind: 'close', deadline: now + 1500, fired: false })
            doHide(now)
            if (a.postWaitMs >= 150 && !useHandoffPending) {
              checkUseSuccessStatus = true
            }
          } else {
            expectVisibleAfterUseGone = true
            goneDue = now + 100
            reached.add('use-value-opener-gone')
          }
          if (a.postWaitMs > 0) advanceVirtualTime(a.postWaitMs)
        }
        break
      }
      case 'pagehide': {
        doHide(now)
        advanceVirtualTime(150)
        break
      }
      case 'gesture': {
        if (a.event !== 'visibility_hidden') {
          if (visible) {
            const left = Math.max(0, Math.ceil((deadline - now) / 1000))
            secsText = String(left)
            if (left <= 0) doHide(now)
          } else if (clipState === 'needs_retry' || clearInFlight) {
            const ok = clearAttempt()
            if (ok && clipState === 'idle') reached.add('retry-cleared')
          }
        }
        advanceVirtualTime(150)
        break
      }
    }

    const goneSaid = goneDue !== null && visible && now >= goneDue
    if (goneSaid || !visible) goneDue = null
    steps.push(
      makeExpectation(
        i + 1,
        defaultPrevented,
        expectedCopiedPayload,
        expectVisibleAfterUseGone,
        checkUseSuccessStatus,
        goneSaid,
      ),
    )
  }

  // Final drain matching the driver
  if (pendingWrites.length > 0 || clearInFlight) goneDue = null
  let progress = true
  while (progress) {
    progress = false
    while (pendingWrites.length > 0) {
      progress = true
      const w = pendingWrites.shift()!
      if (w.succeed && !refuseWrites) {
        clipText = keep(w.text)
        trackedValue = w.text
        userOverwroteAfterOwn = false
        if (visible) {
          clipState = 'owned'
          deadline = now + delay * 1000
          secsText = String(delay)
        } else {
          reached.add('pending-copy-raced-hide')
          clipState = 'owned'
          if (pendingWrites.length === 0) {
            const done = clearAttempt()
            flushExits(now, done)
          }
        }
      } else if (!visible && pendingWrites.length === 0) {
        if (clipState === 'owned' || clipState === 'needs_retry') {
          reached.add('failed-pending-clears-earlier')
        }
        const done = clearAttempt()
        flushExits(now, done)
      }
    }
    while (settleDeferredRead(now)) {
      progress = true
    }
  }
  advanceVirtualTime(2000)
  const finalExpectation = makeExpectation(
    history.actions.length + 1,
    null,
    null,
    false,
    false,
    goneDue !== null && visible,
  )

  return {
    effectiveDelay: delay,
    steps,
    finalExpectation,
    reachedStates: [...reached],
  }
}
