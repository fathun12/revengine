import pytest

from revengine.core import readcode

SAMPLE = '''import { a } from "./a.js";
import { z } from "zod";

/** A stored finding. */
export interface Evidence {
  readonly id: string;
  readonly result: unknown;
}

export type Kind = "a" | "b";

/** Builds one record. */
export const makeEvidence = (
  id: string,
  result: unknown,
): Evidence => {
  return { id, result };
};

export class Store {
  add(item: Evidence): void {}
  private find(id: string) {}
}
'''


def test_summarize_shapes(tmp_path):
    p = tmp_path / "s.ts"
    p.write_text(SAMPLE, encoding="utf-8")
    out = readcode.summarize(p)
    text = "\n".join(out)
    assert out[1] == "Impor lokal: ./a.js"
    assert "doc: A stored finding." in text
    assert "readonly id: string;" in text
    assert '    export type Kind = "a" | "b";' in out
    assert "doc: Builds one record." in text
    assert "): Evidence =>" in text
    assert "metode: add, find" in text


def test_summarize_rejects_other_files(tmp_path):
    p = tmp_path / "a.txt"
    p.write_text("x = 1", encoding="utf-8")
    with pytest.raises(ValueError):
        readcode.summarize(p)