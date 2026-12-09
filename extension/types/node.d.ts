// Ambient types for exactly the parts of Node's test runner and strict
// assertions the tests use, so no @types/node dependency is needed.

declare module "node:test" {
  type TestFunction = () => void | Promise<void>;

  /**
   * Registers a test. Node returns a promise the runner already tracks; it is
   * typed void because top-level tests are not awaited.
   */
  export function test(name: string, fn: TestFunction): void;
}

declare module "node:assert/strict" {
  export function equal<T>(actual: unknown, expected: T, message?: string): asserts actual is T;
  export function deepEqual<T>(actual: unknown, expected: T, message?: string): asserts actual is T;
  export function doesNotMatch(value: string, pattern: RegExp, message?: string): void;
  export function ok(value: unknown, message?: string): asserts value;
}
