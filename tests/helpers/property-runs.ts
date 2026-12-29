/**
 * @fileoverview Contiguous fast-check runs with reproducible offsets.
 * @module tests/helpers/property-runs
 */

/** A one-component replay path skips draws without changing the seed or shrinking a failure. */
export function propertyRuns(seed: number, total: number) {
  const size = 250;
  return Array.from({ length: Math.ceil(total / size) }, (_, index) => ({
    seed,
    path: String(index * size),
    numRuns: Math.min(size, total - index * size),
  }));
}
