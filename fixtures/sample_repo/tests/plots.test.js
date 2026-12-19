// Invented fixture test; NeonREA never runs it.
import { test } from "node:test";
import assert from "node:assert";
import { rowsFor } from "../src/plots.js";

test("rowsFor splits beds into rows", () => {
  assert.deepStrictEqual(rowsFor(4, 2), [2, 2]);
});
