import assert from "node:assert/strict";
import test from "node:test";
import { segments } from "../static/spans.mjs";

test("code points, line endings and raw HTML survive highlight splitting", () => {
  const text = "🍀\r\n<a>Sam</a>";
  assert.deepEqual([...segments(text, [{ id: 2, start: 6, end: 9 }])], [
    { text: "🍀\r\n<a>", ids: [] },
    { text: "Sam", ids: [2] },
    { text: "</a>", ids: [] },
  ]);
});

test("nested, identical, crossing and adjacent spans preserve all IDs", () => {
  const results = [...segments("abcdefgh", [
    { id: 0, start: 0, end: 5 },
    { id: 1, start: 2, end: 4 },
    { id: 2, start: 2, end: 4 },
    { id: 3, start: 3, end: 7 },
    { id: 4, start: 7, end: 8 },
  ])];
  assert.deepEqual(results.map(part => part.ids), [[0], [0,1,2], [0,1,2,3], [0,3], [3], [4]]);
  assert.equal(results.map(part => part.text).join(""), "abcdefgh");
});

test("a filter that hides every finding preserves the full document", () => {
  assert.deepEqual([...segments("plain", [])], [{ text: "plain", ids: [] }]);
  assert.deepEqual([...segments("", [])], []);
});
