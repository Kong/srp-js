import { describe, expect, it } from "vitest";

import * as srp from "..";

describe("package exports", () => {
  it("exports Buffer used by Insomnia vault key client", () => {
    expect(typeof srp.Buffer?.from).toBe("function");
  });
});
