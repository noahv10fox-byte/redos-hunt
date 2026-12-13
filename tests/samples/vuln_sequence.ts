// Repeated group with a sequence of quantifiers inside it.
export function isWordRun(value: string): boolean {
  const pattern = /^(\w+\s?)*$/;
  return pattern.test(value);
}
