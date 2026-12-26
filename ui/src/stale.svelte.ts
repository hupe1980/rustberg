/** Props a test can change after mounting: runes compile only in a `.svelte.ts` module. */
export function reactive<T extends object>(props: T): T {
  const state = $state(props);
  return state;
}
