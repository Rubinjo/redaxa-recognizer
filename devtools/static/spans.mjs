// The recognizer indexes Unicode code points. JavaScript string slices use UTF-16.
export function* segments(text, findings) {
  const chars = Array.from(text);
  const events = new Map();
  for (const { id, start, end } of findings) {
    for (const at of [start, end]) {
      if (!events.has(at)) events.set(at, []);
      events.get(at).push({ id, begin: at === start });
    }
  }
  let cursor = 0;
  const active = new Set();
  for (const at of [...events.keys()].sort((a, b) => a - b)) {
    if (at > cursor) yield { text: chars.slice(cursor, at).join(""), ids: [...active] };
    for (const { id, begin } of events.get(at)) {
      if (begin) active.add(id);
      else active.delete(id);
    }
    cursor = at;
  }
  if (cursor < chars.length) yield { text: chars.slice(cursor).join(""), ids: [] };
}
