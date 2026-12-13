// Alternatives with a common prefix, inside a repeated group.
export function isWord(value: string): boolean {
  const pattern = /^(foo|foobar)+$/;
  return pattern.test(value);
}
