/-
  EmitGoldenVectors — Deterministic LF-clean Pure-Init Lean 4.37.0 Golden-Vector Emitter.
  Supports `--stdout` (for CI `diff -u` parity) and `--out <path>` (default `../artifacts/golden_vectors.json`).
-/
import DjangoCodeCert.Spec.VectorSchema

open DjangoCodeCert.Spec.VectorSchema

def main (args : List String) : IO Unit := do
  let payload := djRenderGoldenVectorsJson
  match args with
  | ["--stdout"] =>
      IO.print payload
  | ["--out", outPath] =>
      IO.FS.writeFile outPath payload
  | [] =>
      IO.FS.writeFile "../artifacts/golden_vectors.json" payload
  | _ =>
      throw (IO.userError "Usage: emit_golden_vectors [--stdout | --out <path>]")
