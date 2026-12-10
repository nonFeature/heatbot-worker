import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { runInNewContext } from 'node:vm';

// Execute the actual build entry, not a second copy of its enhancement logic.
// The real Material component is additionally exercised in a browser.
const build = await readFile(new URL('../scripts/build-callback.mjs', import.meta.url), 'utf8');
const entry = build.match(/contents: `import '@material\/web\/button\/filled-button\.js';\n([\s\S]*?)`,/)[1]
  .replace(/void enhanceAction\(\);\s*$/, 'enhanceAction();');

function fixture(fault) {
  const originals = [{ cloneNode: () => ({ cloned: 'icon' }) }, { cloneNode: () => ({ cloned: 'label' }) }];
  let replacement;
  let candidate;
  let retained = true;
  const fallback = {
    id: 'telegram-link',
    childNodes: originals,
    getAttribute: () => 'tg://',
    after(button) { candidate = button; },
    replaceWith(button) { retained = false; replacement = button; },
  };
  class MaterialButton {
    style = { display: '', removeProperty() { this.display = ''; } };
    shadowRoot = { querySelector: () => fault === 'missing-link' ? null : ({ getAttribute: () => fault === 'wrong-href' ? 'https://example.invalid' : 'tg://' }) };
    updateComplete = fault === 'pending' ? new Promise(() => {}) : Promise.resolve(true);
    append(...nodes) { this.nodes = nodes; }
    remove() { this.removed = true; }
    focus() { this.focused = true; }
  }
  const document = {
    activeElement: fault === 'focused' ? fallback : null,
    getElementById: () => fallback,
    createElement() {
      if (fault === 'constructor') throw new Error('component constructor failed');
      if (fault === 'wrong-instance') return {};
      const button = new MaterialButton();
      if (fault === 'render') button.updateComplete = Promise.reject(new Error('render failed'));
      return button;
    },
  };
  const sandbox = {
    document,
    customElements: { get: () => fault === 'unregistered' ? undefined : MaterialButton },
    HTMLElement: class {},
    ElementInternals: class {},
  };
  if (fault !== 'missing-attach') sandbox.HTMLElement.prototype.attachInternals = () => {};
  if (fault !== 'missing-form-value') sandbox.ElementInternals.prototype.setFormValue = () => {};
  if (fault === 'missing-internals') delete sandbox.ElementInternals;
  return { sandbox, fallback, originals, state: () => ({ retained, replacement, candidate }) };
}

for (const fault of ['unregistered', 'missing-attach', 'missing-internals', 'missing-form-value', 'constructor', 'wrong-instance', 'render', 'missing-link', 'wrong-href']) {
  test(`Telegram fallback survives ${fault}`, async () => {
    const f = fixture(fault);
    await runInNewContext(entry, f.sandbox);
    const { retained, candidate } = f.state();
    assert.equal(retained, true);
    assert.equal(f.fallback.getAttribute('href'), 'tg://');
    assert.equal(f.fallback.childNodes, f.originals, 'do not move original icon/label before success');
    if (candidate) assert.equal(candidate.removed, true);
  });
}

test('pending Material initialization leaves a visible native recovery link', async () => {
  const f = fixture('pending');
  runInNewContext(entry, f.sandbox);
  assert.equal(f.state().retained, true);
  assert.equal(f.state().candidate.hidden, true);
  assert.equal(f.state().candidate.style.display, 'none');
});

test('focus failure after upgrade restores the original native link', async () => {
  const f = fixture('focus-failure');
  f.sandbox.document.activeElement = f.fallback;
  const create = f.sandbox.document.createElement;
  f.sandbox.document.createElement = () => {
    const button = create();
    button.focus = () => { throw new Error('focus failed'); };
    button.replaceWith = (node) => { button.restored = node; };
    return button;
  };
  await runInNewContext(entry, f.sandbox);
  assert.equal(f.state().replacement.restored, f.fallback);
});

for (const mode of ['normal', 'focused']) {
  test(`successful Material rendering replaces the native link (${mode})`, async () => {
    const f = fixture(mode);
    await runInNewContext(entry, f.sandbox);
    const { retained, replacement } = f.state();
    assert.equal(retained, false);
    assert.equal(replacement.id, 'telegram-link');
    assert.equal(replacement.href, 'tg://');
    assert.equal(replacement.hidden, false);
    assert.equal(replacement.style.display, '');
    assert.equal(replacement.nodes.length, f.originals.length);
    assert.notEqual(replacement.nodes[0], f.originals[0]);
    assert.equal(Boolean(replacement.focused), mode === 'focused');
  });
}
